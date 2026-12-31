/**
 * Core invariant: Regression suite for Slice A execution-contract hardening —
 * atomic full-step idempotency fingerprinting (H1), `CommitUnknown` preservation
 * across retries (H2), `reconcileChildren` unknown-ID rollback in both
 * `three-step` and `merge` modes (H3), production `heldLocks` enforcement (H4),
 * transitive graph-wide `planLockOrder` (M5), extracted CTE write-set checking
 * against `touchesTables` (Opus M3), `loadState.read.query` read-only guard
 * (Opus M4), qualified constraint disambiguation + atomic conflict detection
 * (M6), and operation-label validation before envelope comments (L1).
 */

import { fromPgPool } from "@pgcanon/tx";
import pg from "pg";
import { afterEach, describe, expect, inject, it } from "vitest";
import { assertReadOnlySql, compileCteStatement } from "../src/compile-cte.js";
import { compileEffect, planLockOrderWithIndices } from "../src/compile-write.js";
import { assertCounterAnchorsLocked } from "../src/exec-locks.js";
import { mapWriteSqlState } from "../src/exec-transition-core.js";
import {
  apply,
  asTenant,
  atomic,
  codecs,
  col,
  createPgDriver,
  defineGraph,
  defineTable,
  lockedTransition,
  outputShape,
  type PgDriver,
  type PgLeasedConnection,
  planLockOrder,
  sqlTransition,
  unsafeSql,
} from "../src/index.js";
import { type ClonedDatabaseHandle, cloneTemplateDatabase } from "../src/testing/index.js";
import { expectAsyncInvariantCode, expectInvariantCode } from "./expect-invariant.js";

const TENANT_ID = "01950000-0000-7000-8000-000000000101";
const USER_ID = "01950000-0000-7000-8000-000000000102";
const ID_A = "01950000-0000-7000-8000-000000000110";
const ID_B = "01950000-0000-7000-8000-000000000120";
const ID_UNKNOWN = "01950000-0000-7000-8000-000000000199";
const NOW = "2026-01-01T00:00:00.000000Z";

const contractGraph = defineGraph({
  tenants: defineTable("tenants", {
    scope: { kind: "tenant", tenantKey: "id" },
    lifecycle: { kind: "mutable" },
    columns: {
      id: col.uuid().default(),
      name: col.text(),
      owner_count: col.integer().default(),
    },
    primaryKey: ["id"],
    grants: { app_web: { select: true, update: ["name"] } },
  }),
  proposals: defineTable("proposals", {
    scope: { kind: "tenant" },
    lifecycle: { kind: "mutable" },
    columns: {
      tenant_id: col.uuid(),
      id: col.uuid().default(),
      customer_code: col.text(),
      title: col.text(),
      version: col.integer().default(),
      total_minor: col.bigint().default(),
    },
    primaryKey: ["tenant_id", "id"],
    checks: [{ name: "shared_check", expression: "version >= 1" }],
    grants: { app_web: { select: true, insert: true, update: ["title", "version"] } },
  }),
  proposal_lines: defineTable("proposal_lines", {
    scope: { kind: "tenant" },
    lifecycle: { kind: "mutable" },
    columns: {
      tenant_id: col.uuid(),
      id: col.uuid().default(),
      proposal_id: col.uuid(),
      position: col.integer(),
      description: col.text(),
      qty_fixed4: col.bigint(),
      unit_price_minor: col.bigint(),
      line_total_minor: col.bigint(),
    },
    primaryKey: ["tenant_id", "id"],
    checks: [{ name: "shared_check", expression: "position >= 1" }],
    uniques: [
      {
        name: "proposal_lines_position_unique",
        columns: ["tenant_id", "proposal_id", "position"],
        deferrable: "IMMEDIATE",
      },
    ],
    foreignKeys: [
      {
        name: "proposal_lines_proposal_fk",
        columns: ["tenant_id", "proposal_id"],
        referencesTable: "proposals",
        referencesColumns: ["tenant_id", "id"],
        onDelete: "RESTRICT",
      },
    ],
    grants: { app_web: { select: true, insert: true, update: true, delete: true } },
  }),
  export_batches: defineTable("export_batches", {
    scope: { kind: "tenant" },
    lifecycle: { kind: "mutable" },
    columns: {
      tenant_id: col.uuid(),
      id: col.uuid().default(),
      batch_code: col.text(),
      sealed_at: col.timestamptz().nullable(),
      created_by: col.uuid(),
    },
    primaryKey: ["tenant_id", "id"],
    uniques: [{ name: "export_batches_tenant_code_unique", columns: ["tenant_id", "batch_code"] }],
    grants: { app_web: { select: true, insert: true, update: ["batch_code", "sealed_at"] } },
  }),
});

const lineAnchorGraph = contractGraph.invariants([
  {
    kind: "counterOnAnchor",
    name: "total",
    sourceTable: "proposal_lines",
    anchorTable: "proposals",
    counterColumn: "total_minor",
    ownerRole: "invariant_owner",
    triggerName: "sync_total",
    constraintName: "total",
    readPredicateSql: "total_minor >= 0",
    recomputeSql: "SELECT 1",
  },
]);

const okShape = outputShape({ ok: codecs.boolean });

function inferCommandTag(sql: string): string {
  const stripped = sql.replace(/\/\*[\s\S]*?\*\//g, "").trim();
  const verb = stripped.split(/\s+/)[0]?.toUpperCase() ?? "";
  return verb === "WITH" ? "SELECT" : verb;
}

function makeFakeDriver(
  handler: (
    sql: string,
    params: readonly unknown[] | undefined,
    attemptIdx: number,
  ) => Promise<{
    readonly rows: readonly Record<string, unknown>[];
    readonly rowCount: number;
    readonly command?: string;
  }>,
): {
  readonly driver: PgDriver;
  readonly queries: string[];
  readonly destroyed: boolean[];
} {
  const queries: string[] = [];
  const destroyed: boolean[] = [];
  let connCount = 0;

  const driver: PgDriver = {
    async query<TRow>(sql: string, params?: readonly unknown[]) {
      queries.push(sql);
      const res = await handler(sql, params, connCount);
      return { command: inferCommandTag(sql), ...res } as unknown as {
        readonly rows: readonly TRow[];
        readonly rowCount: number;
      };
    },
    async connect(): Promise<PgLeasedConnection> {
      const myAttempt = connCount;
      connCount += 1;
      return {
        async query<TRow>(sql: string, params?: readonly unknown[]) {
          queries.push(sql);
          const res = await handler(sql, params, myAttempt);
          return { command: inferCommandTag(sql), ...res } as unknown as {
            readonly rows: readonly TRow[];
            readonly rowCount: number;
          };
        },
        release(destroy?: boolean) {
          destroyed.push(destroy === true);
        },
      };
    },
    async close() {},
  };
  return { driver, queries, destroyed };
}

let dbCounter = 0;

async function openAntiTodoClone(label: string): Promise<{
  readonly clone: ClonedDatabaseHandle;
  readonly web: PgDriver;
  readonly migrator: PgDriver;
  cleanup(): Promise<void>;
}> {
  const cfg = inject("pgTestConfig");
  dbCounter += 1;
  const clone = await cloneTemplateDatabase(
    {
      adminUrl: cfg.adminUrl,
      templateName: cfg.templateName,
      connectRoles: ["migrator", "app_web", "app_worker"],
    },
    `pgc_slice_a_${label}_${process.pid}_${dbCounter}`,
  );
  const web = createPgDriver({
    connectionString: clone.urlFor("app_web", "pgcanon_app_web"),
    max: 6,
    applicationName: "pgcanon_slice_a_web",
  });
  const migrator = createPgDriver({
    connectionString: clone.urlFor("migrator", "pgcanon_migrator"),
    max: 4,
    applicationName: "pgcanon_slice_a_migrator",
  });
  return {
    clone,
    web,
    migrator,
    async cleanup() {
      await Promise.allSettled([web.close(), migrator.close()]);
      await clone.drop();
    },
  };
}

describe("Slice A unit regressions: H2, M5, M3, M4, M6, L1", () => {
  const scope = asTenant(TENANT_ID, USER_ID);

  it("H2: preserves CommitUnknown across retries when attempt 0 drops after COMMIT and attempt 1 drops before receipt resolution", async () => {
    const keyed = sqlTransition(contractGraph, {
      name: "h2.keyed_retry",
      scopes: ["tenant"],
      touchesTables: ["proposals"],
      output: okShape,
      idempotency: () => ({ key: "h2-k1", canonicalInput: { id: ID_A } }),
      execute: async () => ({ kind: "applied", value: { ok: true } }),
    });

    // Attempt 0 drops AFTER COMMIT; attempt 1 drops during scope entry (pre-COMMIT) -> CommitUnknown!
    const makePostThenPreDrop = () =>
      makeFakeDriver(async (sql, _params, attempt) => {
        if (attempt === 0) {
          if (sql.includes("app.enter_tenant_user")) {
            return { rows: [{ now_utc: NOW, actor_role: "owner" }], rowCount: 1 };
          }
          if (sql.includes("receipt.insert")) {
            return { rows: [{ id: ID_B }], rowCount: 1 };
          }
          if (sql === "COMMIT") {
            throw new Error("Connection terminated unexpectedly");
          }
          return { rows: [], rowCount: 0 };
        }
        if (sql.includes("app.enter_tenant_user")) {
          throw new Error("Connection terminated unexpectedly");
        }
        return { rows: [], rowCount: 0 };
      });
    const fakeSingle = makePostThenPreDrop();

    const singleRes = await apply(fakeSingle.driver, keyed, scope, {}, { maxRetries: 1 });
    expect(singleRes.status).toBe("rejected");
    if (singleRes.status === "rejected") {
      expect(singleRes.reason).toEqual({ kind: "CommitUnknown" });
    }
    expect(fakeSingle.destroyed).toEqual([true, true]);

    // Same invariant in atomic(): attempt 0 post-COMMIT drop, attempt 1 pre-COMMIT drop -> CommitUnknown!
    const fakeAtomic = makePostThenPreDrop();
    const atomicRes = await atomic(fakeAtomic.driver, scope, [[keyed as never, {}]], {
      maxRetries: 1,
    });
    expect(atomicRes.status).toBe("rejected");
    if (atomicRes.status === "rejected") {
      expect(atomicRes.reason).toEqual({ kind: "CommitUnknown" });
    }
    expect(fakeAtomic.destroyed).toEqual([true, true]);

    // Attempt 0 post-COMMIT drop, attempt 1 sees entry === null -> CommitUnknown (not NotFound)!
    const fakeEntryNull = makeFakeDriver(async (sql, _params, attempt) => {
      if (attempt === 0) {
        if (sql.includes("app.enter_tenant_user")) {
          return { rows: [{ now_utc: NOW, actor_role: "owner" }], rowCount: 1 };
        }
        if (sql.includes("receipt.insert")) {
          return { rows: [{ id: ID_B }], rowCount: 1 };
        }
        if (sql === "COMMIT") {
          throw new Error("Connection terminated unexpectedly");
        }
        return { rows: [], rowCount: 0 };
      }
      if (sql.includes("app.enter_tenant_user")) {
        return { rows: [], rowCount: 0 };
      }
      return { rows: [], rowCount: 0 };
    });
    const entryNullRes = await apply(fakeEntryNull.driver, keyed, scope, {}, { maxRetries: 1 });
    expect(entryNullRes.status === "rejected" && entryNullRes.reason).toEqual({
      kind: "CommitUnknown",
    });

    // Attempt 0 post-COMMIT drop, attempt 1 exhausts retries via 40001 -> CommitUnknown (not Contended)!
    const fakeExhaust = makeFakeDriver(async (sql, _params, attempt) => {
      if (attempt === 0) {
        if (sql.includes("app.enter_tenant_user")) {
          return { rows: [{ now_utc: NOW, actor_role: "owner" }], rowCount: 1 };
        }
        if (sql.includes("receipt.insert")) {
          return { rows: [{ id: ID_B }], rowCount: 1 };
        }
        if (sql === "COMMIT") {
          throw new Error("Connection terminated unexpectedly");
        }
        return { rows: [], rowCount: 0 };
      }
      if (sql.includes("app.enter_tenant_user")) {
        throw Object.assign(new Error("serialization failure"), { code: "40001" });
      }
      return { rows: [], rowCount: 0 };
    });
    const exhaustRes = await apply(fakeExhaust.driver, keyed, scope, {}, { maxRetries: 1 });
    expect(exhaustRes.status === "rejected" && exhaustRes.reason).toEqual({
      kind: "CommitUnknown",
    });
  });

  it("M5: planLockOrder builds a strictly transitive, permutation-invariant total order for partial lockOrder", () => {
    const equalDepthGraph = defineGraph({
      a: defineTable("a", {
        scope: { kind: "global", public: true },
        lifecycle: { kind: "mutable" },
        columns: { id: col.uuid() },
        primaryKey: ["id"],
        grants: { app_web: { select: true } },
      }),
      b: defineTable("b", {
        scope: { kind: "global", public: true },
        lifecycle: { kind: "mutable" },
        columns: { id: col.uuid() },
        primaryKey: ["id"],
        grants: { app_web: { select: true } },
      }),
      c: defineTable("c", {
        scope: { kind: "global", public: true },
        lifecycle: { kind: "mutable" },
        columns: { id: col.uuid() },
        primaryKey: ["id"],
        grants: { app_web: { select: true } },
      }),
    }).lockOrder(["c", "a"]);

    const perms: readonly (readonly ("a" | "b" | "c")[])[] = [
      ["a", "b", "c"],
      ["a", "c", "b"],
      ["b", "a", "c"],
      ["b", "c", "a"],
      ["c", "a", "b"],
      ["c", "b", "a"],
    ];

    const results = perms.map((order) =>
      planLockOrder(
        equalDepthGraph,
        order.map((table) => ({ kind: "scopeLock" as const, table, where: { id: ID_A } })),
      ).map((l) => (l.kind === "advisoryLock" ? l.key : l.table)),
    );

    const expected = results[0];
    expect(expected).toEqual(["b", "c", "a"]);
    for (const r of results) {
      expect(r).toEqual(expected);
    }
    // Pairwise checks match total order cleanly (c before a).
    expect(
      planLockOrder(equalDepthGraph, [
        { kind: "scopeLock", table: "a", where: { id: ID_A } },
        { kind: "scopeLock", table: "c", where: { id: ID_A } },
      ]).map((l) => (l.kind === "advisoryLock" ? l.key : l.table)),
    ).toEqual(["c", "a"]);
  });

  it("Opus M3 & M4: rejects undeclared CTE SQL writes (PGCANON_UNDECLARED_TOUCH) and DML/DDL/multi-stmt in loadState.read.query (PGCANON_READ_ONLY_VIOLATION)", async () => {
    const undeclaredCteWrite = sqlTransition(contractGraph, {
      name: "m3.undeclared_cte_write",
      scopes: ["tenant"],
      touchesTables: ["proposals"],
      output: okShape,
      execute: async ({ queryCte }) => {
        // Deliberately omits stage.writesTable while writing `proposal_lines` in raw SQL!
        await queryCte(
          "m3.sneaky_write",
          [
            {
              name: "sneaky",
              readsTables: [],
              sql: "UPDATE public.proposal_lines SET description = 'pwned' WHERE id = $1::uuid RETURNING id",
              params: [{ value: ID_A, pgType: "uuid" }],
            },
          ],
          "SELECT id FROM sneaky",
        );
        return { kind: "applied", value: { ok: true } };
      },
    });

    const fake = makeFakeDriver(async (sql) => {
      if (sql.includes("app.enter_tenant_user")) {
        return { rows: [{ now_utc: NOW, actor_role: "owner" }], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    });

    await expectAsyncInvariantCode(
      () => apply(fake.driver, undeclaredCteWrite, scope, {}),
      "PGCANON_UNDECLARED_TOUCH",
    );
    expect(fake.queries.some((q) => q.includes("UPDATE public.proposal_lines"))).toBe(false);

    // Opus M4: pure assertReadOnlySql checks
    for (const badSql of [
      "UPDATE public.proposals SET title = 'x'",
      "INSERT INTO public.proposals (title) VALUES ('x')",
      "DELETE FROM public.proposals WHERE id = $1::uuid",
      "MERGE INTO public.proposals USING (SELECT 1) s ON true WHEN MATCHED THEN DELETE",
      "TRUNCATE public.proposals",
      "CREATE TABLE evil (id int)",
      "ALTER TABLE public.proposals ADD COLUMN x int",
      "DROP TABLE public.proposals",
      "GRANT SELECT ON public.proposals TO app_web",
      "REVOKE SELECT ON public.proposals FROM app_web",
      "COPY public.proposals TO PROGRAM 'id'",
      "LOCK TABLE public.proposals IN ACCESS EXCLUSIVE MODE",
      "CALL app.do_something()",
      "SELECT 1; SELECT 2",
      "WITH w AS (UPDATE public.proposals SET title = 'x' RETURNING id) SELECT id FROM w",
    ]) {
      expectInvariantCode(
        () => assertReadOnlySql(contractGraph, badSql, "m4.check"),
        "PGCANON_READ_ONLY_VIOLATION",
      );
    }

    // Legitimate SELECTs, literals/comments containing DML words, quoted identifiers, and FOR UPDATE pass.
    for (const okSql of [
      "SELECT id, 'UPDATE DELETE' AS note FROM public.proposals /* DROP TABLE x */",
      'SELECT "update", "delete" FROM public.proposals WHERE tenant_id = $1::uuid',
      "SELECT id FROM public.proposals WHERE id = $1::uuid FOR UPDATE",
      "SELECT id FROM public.proposals WHERE id = $1::uuid FOR NO KEY UPDATE",
      "SELECT id FROM public.proposals WHERE id = $1::uuid FOR SHARE",
    ]) {
      expect(() => assertReadOnlySql(contractGraph, okSql, "m4.ok")).not.toThrow();
    }

    const mutatingLoadState = lockedTransition(contractGraph, {
      name: "m4.mutating_load_state",
      scopes: ["tenant"],
      touchesTables: ["proposals"],
      output: okShape,
      locks: () => [],
      loadState: async ({ read }) => {
        await read.query("UPDATE public.proposals SET title = 'bad' WHERE id = $1::uuid", [ID_A]);
        return {};
      },
      decide: () => ({ kind: "notFound" }),
    });

    await expectAsyncInvariantCode(
      () => apply(fake.driver, mutatingLoadState, scope, {}),
      "PGCANON_READ_ONLY_VIOLATION",
    );
    expect(fake.queries.some((q) => q.includes("UPDATE public.proposals"))).toBe(false);
  });

  it("M6: supports qualified schema.table.constraint and table.constraint disambiguation and rejects conflicting atomic maps", async () => {
    const trA = sqlTransition(contractGraph, {
      name: "m6.tr_a",
      scopes: ["tenant"],
      touchesTables: ["proposals"],
      output: okShape,
      onConstraint: {
        "proposals.shared_check": "ProposalCheckFailed",
        shared_check: "FallbackCheckFailed",
      },
      execute: async () => ({ kind: "applied", value: { ok: true } }),
    });
    const trB = sqlTransition(contractGraph, {
      name: "m6.tr_b",
      scopes: ["tenant"],
      touchesTables: ["proposal_lines"],
      output: okShape,
      onConstraint: {
        "public.proposal_lines.shared_check": "LineCheckFailed",
      },
      execute: async () => ({ kind: "applied", value: { ok: true } }),
    });

    const merged = { ...trA.onConstraint, ...trB.onConstraint };
    const mkCheckErr = (schema: string | undefined, table: string | undefined) =>
      Object.assign(new Error("check failed"), {
        code: "23514",
        constraint: "shared_check",
        ...(schema !== undefined ? { schema } : {}),
        ...(table !== undefined ? { table } : {}),
      });

    expect(mapWriteSqlState(mkCheckErr("public", "proposal_lines"), merged)).toEqual({
      kind: "ConstraintViolation",
      code: "LineCheckFailed",
      constraint: "shared_check",
    });
    expect(mapWriteSqlState(mkCheckErr("public", "proposals"), merged)).toEqual({
      kind: "ConstraintViolation",
      code: "ProposalCheckFailed",
      constraint: "shared_check",
    });
    expect(mapWriteSqlState(mkCheckErr(undefined, undefined), merged)).toEqual({
      kind: "ConstraintViolation",
      code: "FallbackCheckFailed",
      constraint: "shared_check",
    });

    const trConflict = sqlTransition(contractGraph, {
      name: "m6.tr_conflict",
      scopes: ["tenant"],
      touchesTables: ["proposals"],
      output: okShape,
      onConstraint: {
        "proposals.shared_check": "DifferentCode",
      },
      execute: async () => ({ kind: "applied", value: { ok: true } }),
    });

    const fake = makeFakeDriver(async () => ({ rows: [], rowCount: 0 }));
    await expectAsyncInvariantCode(
      () =>
        atomic(fake.driver, scope, [
          [trA as never, {}],
          [trConflict as never, {}],
        ]),
      "PGCANON_ATOMIC_CONSTRAINT_CONFLICT",
    );
  });

  it("L1: rejects unsafe operation labels in transitions, atomic(), and unsafeSql()", async () => {
    expectInvariantCode(
      () =>
        sqlTransition(contractGraph, {
          name: "bad */ ; DROP TABLE x",
          scopes: ["tenant"],
          touchesTables: ["proposals"],
          output: okShape,
          execute: async () => ({ kind: "applied", value: { ok: true } }),
        }),
      "PGCANON_INVALID_OPERATION_NAME",
    );

    expectInvariantCode(
      () =>
        lockedTransition(contractGraph, {
          name: "bad */ ; DROP TABLE x",
          scopes: ["tenant"],
          touchesTables: ["proposals"],
          output: okShape,
          locks: () => [],
          loadState: async () => ({}),
          decide: () => ({ kind: "notFound" }),
        }),
      "PGCANON_INVALID_OPERATION_NAME",
    );

    const safe = sqlTransition(contractGraph, {
      name: "l1.safe",
      scopes: ["tenant"],
      touchesTables: ["proposals"],
      output: okShape,
      execute: async () => ({ kind: "applied", value: { ok: true } }),
    });
    const fake = makeFakeDriver(async () => ({ rows: [], rowCount: 0 }));

    await expectAsyncInvariantCode(
      () =>
        atomic(fake.driver, scope, [[safe as never, {}]], {
          operation: "bad */ ; DROP TABLE x",
        }),
      "PGCANON_INVALID_OPERATION_NAME",
    );

    await expectAsyncInvariantCode(
      () =>
        unsafeSql(fake.driver, scope, "SELECT 1::text", [], codecs.text, {
          operation: "bad */ ; DROP TABLE x",
        }),
      "PGCANON_INVALID_OPERATION_NAME",
    );
  });
});

describe("Slice A live PG 18 regressions: H1, H3, H4", () => {
  let activeDb: Awaited<ReturnType<typeof openAntiTodoClone>> | undefined;

  afterEach(async () => {
    if (activeDb !== undefined) {
      await activeDb.cleanup();
      activeDb = undefined;
    }
  });

  async function seedProposalAndBatch(
    migrator: PgDriver,
    web: PgDriver,
  ): Promise<{
    readonly tenantId: string;
    readonly userId: string;
    readonly proposalId: string;
    readonly line1Id: string;
    readonly line2Id: string;
    readonly otherProposalId: string;
    readonly otherLineId: string;
    readonly batchId: string;
  }> {
    const userRes = await migrator.query<{ readonly id: string }>(
      "INSERT INTO public.users (email, name) VALUES ('slicea@example.com', 'Slice A') RETURNING id::text AS id",
    );
    const userId = userRes.rows[0]?.id ?? "";
    const conn = await web.connect();
    let tenantId = "";
    try {
      await conn.query("BEGIN");
      await conn.query("SELECT now_utc FROM app.enter_user($1::uuid)", [userId]);
      const tenantRes = await conn.query<{ readonly tenant_id: string }>(
        "SELECT tenant_id::text AS tenant_id FROM app.create_tenant('Slice A Co', NULL)",
      );
      tenantId = tenantRes.rows[0]?.tenant_id ?? "";
      await conn.query("COMMIT");
    } catch (error) {
      await conn.query("ROLLBACK").catch(() => {});
      throw error;
    } finally {
      conn.release();
    }
    const p1Res = await migrator.query<{ readonly id: string }>(
      `INSERT INTO public.proposals (tenant_id, customer_code, title, status, version, total_minor, credited_minor, created_by)
       VALUES ($1::uuid, 'C1', 'P1', 'draft', 1, 300, 0, $2::uuid) RETURNING id::text AS id`,
      [tenantId, userId],
    );
    const proposalId = p1Res.rows[0]?.id ?? "";
    const p2Res = await migrator.query<{ readonly id: string }>(
      `INSERT INTO public.proposals (tenant_id, customer_code, title, status, version, total_minor, credited_minor, created_by)
       VALUES ($1::uuid, 'C2', 'P2', 'draft', 1, 100, 0, $2::uuid) RETURNING id::text AS id`,
      [tenantId, userId],
    );
    const otherProposalId = p2Res.rows[0]?.id ?? "";

    const l1Res = await migrator.query<{ readonly id: string }>(
      `INSERT INTO public.proposal_lines (tenant_id, proposal_id, position, description, qty_fixed4, unit_price_minor, line_total_minor)
       VALUES ($1::uuid, $2::uuid, 1, 'Line 1', 10000, 100, 100) RETURNING id::text AS id`,
      [tenantId, proposalId],
    );
    const l2Res = await migrator.query<{ readonly id: string }>(
      `INSERT INTO public.proposal_lines (tenant_id, proposal_id, position, description, qty_fixed4, unit_price_minor, line_total_minor)
       VALUES ($1::uuid, $2::uuid, 2, 'Line 2', 10000, 200, 200) RETURNING id::text AS id`,
      [tenantId, proposalId],
    );
    const otherLineRes = await migrator.query<{ readonly id: string }>(
      `INSERT INTO public.proposal_lines (tenant_id, proposal_id, position, description, qty_fixed4, unit_price_minor, line_total_minor)
       VALUES ($1::uuid, $2::uuid, 1, 'Other line', 10000, 100, 100) RETURNING id::text AS id`,
      [tenantId, otherProposalId],
    );
    const batchRes = await migrator.query<{ readonly id: string }>(
      `INSERT INTO public.export_batches (tenant_id, batch_code, created_by)
       VALUES ($1::uuid, 'BATCH-1', $2::uuid) RETURNING id::text AS id`,
      [tenantId, userId],
    );
    return {
      tenantId,
      userId,
      proposalId,
      line1Id: l1Res.rows[0]?.id ?? "",
      line2Id: l2Res.rows[0]?.id ?? "",
      otherProposalId,
      otherLineId: otherLineRes.rows[0]?.id ?? "",
      batchId: batchRes.rows[0]?.id ?? "",
    };
  }

  it("H1: atomic 2-step with keyed step A + unkeyed step B rejects changed step B input with IdempotencyConflict", async () => {
    const db = await openAntiTodoClone("h1");
    activeDb = db;
    const seeded = await seedProposalAndBatch(db.migrator, db.web);
    const scope = asTenant(seeded.tenantId, seeded.userId);

    const stepA = sqlTransition<
      { readonly key: string; readonly title: string },
      { readonly ok: typeof codecs.boolean }
    >(contractGraph, {
      name: "h1.step_a",
      scopes: ["tenant"],
      touchesTables: ["proposals"],
      output: okShape,
      idempotency: ({ input }) => ({ key: input.key, canonicalInput: { title: input.title } }),
      execute: async ({ runEffect, input }) => {
        await runEffect({
          kind: "update",
          table: "proposals",
          set: { title: input.title },
          where: { id: seeded.proposalId },
        });
        return { kind: "applied", value: { ok: true } };
      },
    });

    const stepB = sqlTransition<
      { readonly amount: number },
      { readonly amount: typeof codecs.integer }
    >(contractGraph, {
      name: "h1.step_b",
      scopes: ["tenant"],
      touchesTables: ["proposals"],
      output: outputShape({ amount: codecs.integer }),
      execute: async ({ input }) => ({ kind: "applied", value: { amount: input.amount } }),
    });

    const first = await atomic(db.web, scope, [
      [stepA as never, { key: "k1", title: "Alpha" }],
      [stepB as never, { amount: 100 }],
    ]);
    expect(first.status).toBe("applied");

    // Replaying exact same inputs succeeds with `replayed`.
    const replay = await atomic(db.web, scope, [
      [stepA as never, { key: "k1", title: "Alpha" }],
      [stepB as never, { amount: 100 }],
    ]);
    expect(replay.status).toBe("replayed");

    // Changing unkeyed step B's input while keeping step A's key identical MUST conflict!
    const conflict = await atomic(db.web, scope, [
      [stepA as never, { key: "k1", title: "Alpha" }],
      [stepB as never, { amount: 200 }],
    ]);
    expect(conflict.status).toBe("rejected");
    if (conflict.status === "rejected") {
      expect(conflict.reason).toEqual({ kind: "IdempotencyConflict", key: "k1" });
    }
  });

  it.each([
    ["57P01", "terminating connection due to administrator command"],
    ["57P05", "terminating connection due to idle-session timeout"],
  ])(
    "a session that ends (%s) between the body and COMMIT is retried or ConnectionLost, never CommitUnknown (apply, atomic, unsafeSql)",
    async (code, message) => {
      const db = await openAntiTodoClone("ended");
      activeDb = db;
      const seeded = await seedProposalAndBatch(db.migrator, db.web);
      const scope = asTenant(seeded.tenantId, seeded.userId);
      // pg reports a FATAL that arrives while no statement is running as an "error" event on
      // the leased client (for example in the same read as the last statement's
      // ReadyForQuery). The bundled driver latches it, so COMMIT must not be sent at all:
      // nothing committed, and the operation may run again.
      const pool = new pg.Pool({
        connectionString: db.clone.urlFor("app_web", "pgcanon_app_web"),
        max: 2,
      });
      pool.on("error", () => {});
      const endSession = (client: pg.PoolClient | undefined): void => {
        client?.emit("error", Object.assign(new Error(message), { code, severity: "FATAL" }));
      };
      let leased: pg.PoolClient | undefined;
      let endAfterNextStatement = false;
      const patched = new WeakSet<object>();
      pool.on("acquire", (client) => {
        leased = client;
        if (patched.has(client)) return;
        patched.add(client);
        const query = client.query.bind(client) as (...args: unknown[]) => Promise<unknown>;
        Object.assign(client, {
          query: async (...args: unknown[]) => {
            const result = await query(...args);
            if (endAfterNextStatement) {
              endAfterNextStatement = false;
              endSession(client);
            }
            return result;
          },
        });
      });
      const driver = fromPgPool(pool);
      try {
        let runs = 0;
        const endsOnFirstRun = sqlTransition(contractGraph, {
          name: "ended.before_commit",
          scopes: ["tenant"],
          touchesTables: ["proposals"],
          output: okShape,
          execute: async () => {
            runs += 1;
            if (runs === 1) endSession(leased);
            return { kind: "applied", value: { ok: true } };
          },
        });
        expect(await apply(driver, endsOnFirstRun, scope, {})).toMatchObject({ status: "applied" });
        expect(runs).toBe(2);
        runs = 0;
        const atomicResult = await atomic(driver, scope, [[endsOnFirstRun as never, {}]]);
        expect(atomicResult).toMatchObject({ status: "applied" });
        expect(runs).toBe(2);
        const unsafe = await unsafeSql(driver, scope, "SELECT 1::text", [], codecs.text, {
          onTrace: (event) => {
            if (event.phase === "body") endAfterNextStatement = true;
          },
        });
        expect(unsafe).toMatchObject({ status: "rejected", reason: { kind: "ConnectionLost" } });
      } finally {
        await pool.end();
      }
    },
  );

  it("a bind parameter mismatch (08P01 at ERROR) before COMMIT runs the body once and is not ConnectionLost (apply, atomic)", async () => {
    const db = await openAntiTodoClone("bind");
    activeDb = db;
    const seeded = await seedProposalAndBatch(db.migrator, db.web);
    const scope = asTenant(seeded.tenantId, seeded.userId);
    // PostgreSQL answers a Bind with the wrong number of parameters with 08P01 at ERROR and a
    // routine; the session stays usable. The patched client sends that instead of the body's
    // next statement.
    const pool = new pg.Pool({
      connectionString: db.clone.urlFor("app_web", "pgcanon_app_web"),
      max: 2,
    });
    pool.on("error", () => {});
    let mismatchNext = false;
    const patched = new WeakSet<object>();
    pool.on("acquire", (client) => {
      if (patched.has(client)) return;
      patched.add(client);
      const query = client.query.bind(client) as (...args: unknown[]) => Promise<unknown>;
      Object.assign(client, {
        query: async (...args: unknown[]) => {
          if (mismatchNext) {
            mismatchNext = false;
            return query("SELECT $1::int + $2::int AS n", [1]);
          }
          return query(...args);
        },
      });
    });
    const driver = fromPgPool(pool);
    try {
      let runs = 0;
      const mismatched = sqlTransition(contractGraph, {
        name: "bind.mismatch",
        scopes: ["tenant"],
        touchesTables: ["proposals"],
        output: okShape,
        execute: async ({ queryCte }) => {
          runs += 1;
          mismatchNext = true;
          await queryCte(
            "bind.read",
            [{ name: "one", readsTables: [], sql: "SELECT 1 AS n", params: [] }],
            "SELECT n FROM one",
          );
          return { kind: "applied", value: { ok: true } };
        },
      });
      const isBindMismatch = (e: unknown): boolean =>
        typeof e === "object" && e !== null && (e as { code?: unknown }).code === "08P01";
      for (const run of [
        () => apply(driver, mismatched, scope, {}),
        () => atomic(driver, scope, [[mismatched as never, {}]]),
      ]) {
        runs = 0;
        const outcome = await run().then(
          (res: unknown) => res,
          (error: unknown) => error,
        );
        expect(runs).toBe(1);
        expect(outcome).not.toMatchObject({ reason: { kind: "ConnectionLost" } });
        expect(
          isBindMismatch(outcome) ||
            isBindMismatch((outcome as { cause?: unknown }).cause) ||
            isBindMismatch((outcome as { reason?: { cause?: unknown } }).reason?.cause),
        ).toBe(true);
      }
    } finally {
      await pool.end();
    }
  });

  it("H3: reconcileChildren (three-step & merge) rejects unknown or cross-parent non-null IDs and rolls back deletes", async () => {
    const db = await openAntiTodoClone("h3");
    activeDb = db;
    const seeded = await seedProposalAndBatch(db.migrator, db.web);
    const scope = asTenant(seeded.tenantId, seeded.userId);

    for (const mode of ["three-step", "merge"] as const) {
      const mkReconcile = (unknownId: string) =>
        sqlTransition(contractGraph, {
          name: `h3.reconcile_${mode.replace("-", "_")}`,
          scopes: ["tenant"],
          touchesTables: ["proposal_lines"],
          output: okShape,
          execute: async ({ runEffect }) => {
            await runEffect({
              kind: "reconcileChildren",
              table: "proposal_lines",
              parentKey: { proposal_id: seeded.proposalId },
              idColumn: "id",
              columns: [
                "position",
                "description",
                "qty_fixed4",
                "unit_price_minor",
                "line_total_minor",
              ],
              rows: [
                {
                  id: seeded.line1Id,
                  values: {
                    position: 1,
                    description: "Updated line 1",
                    qty_fixed4: 10_000n,
                    unit_price_minor: 100n,
                    line_total_minor: 100n,
                  },
                },
                {
                  id: unknownId,
                  values: {
                    position: 2,
                    description: "Bogus",
                    qty_fixed4: 10_000n,
                    unit_price_minor: 200n,
                    line_total_minor: 200n,
                  },
                },
              ],
              mode,
            });
            return { kind: "applied", value: { ok: true } };
          },
        });

      // Both a nonexistent UUID and another proposal's line ID must fail closed and roll back.
      await expectAsyncInvariantCode(
        () => apply(db.web, mkReconcile(ID_UNKNOWN), scope, {}),
        "PGCANON_RECONCILE_UNKNOWN_ID",
      );
      await expectAsyncInvariantCode(
        () => apply(db.web, mkReconcile(seeded.otherLineId), scope, {}),
        "PGCANON_RECONCILE_UNKNOWN_ID",
      );

      // Existing lines on both proposals MUST remain intact (no committed delete or partial update).
      const p1Lines = await db.migrator.query<{
        readonly id: string;
        readonly description: string;
      }>(
        "SELECT id::text AS id, description FROM public.proposal_lines WHERE proposal_id = $1::uuid ORDER BY position ASC",
        [seeded.proposalId],
      );
      expect(p1Lines.rows).toEqual([
        { id: seeded.line1Id, description: "Line 1" },
        { id: seeded.line2Id, description: "Line 2" },
      ]);
      const p2Lines = await db.migrator.query<{
        readonly id: string;
        readonly description: string;
      }>(
        "SELECT id::text AS id, description FROM public.proposal_lines WHERE proposal_id = $1::uuid",
        [seeded.otherProposalId],
      );
      expect(p2Lines.rows).toEqual([{ id: seeded.otherLineId, description: "Other line" }]);
    }
  });

  it("groups intersecting scope and peer requests across apply and atomic before projecting each result", async () => {
    const db = await openAntiTodoClone("group_locks");
    activeDb = db;
    const { tenantId, userId, proposalId, otherProposalId } = await seedProposalAndBatch(
      db.migrator,
      db.web,
    );
    const scope = asTenant(tenantId, userId);
    const pair = {
      kind: "lockPeers" as const,
      table: "proposals",
      strength: "FOR NO KEY UPDATE" as const,
      keys: [{ id: otherProposalId }, { id: proposalId }, { id: proposalId }],
      selectColumns: ["title"],
    };
    const single = { kind: "scopeLock" as const, table: "proposals", where: { id: proposalId } };
    const groups: string[] = [];
    const seen: unknown[] = [];
    const step = (name: string, locks: readonly (typeof pair | typeof single)[]) =>
      sqlTransition(contractGraph, {
        name,
        scopes: ["tenant"],
        touchesTables: ["proposals"],
        output: okShape,
        locks: () => locks,
        execute: async ({ lockedRows }) => {
          seen.push(...lockedRows);
          return { kind: "applied", value: { ok: true } };
        },
      });
    const trace = ({ sql }: { readonly sql: string }) => {
      if (sql.includes("FROM public.proposals")) groups.push(sql);
    };
    const applied = await apply(
      db.web,
      step("group.single", [single, pair]),
      scope,
      {},
      { onTrace: trace },
    );
    expect(applied.status).toBe("applied");
    expect(groups).toHaveLength(1);
    expect(groups[0]).toContain("ORDER BY t.tenant_id ASC, t.id ASC");
    const titles =
      proposalId < otherProposalId
        ? [{ title: "P1" }, { title: "P2" }]
        : [{ title: "P2" }, { title: "P1" }];
    expect(seen).toEqual([[{ locked: "1" }], titles]);

    const composed = await atomic(
      db.web,
      scope,
      [
        [step("group.first", [pair]), {}],
        [step("group.second", [single]), {}],
      ],
      { onTrace: trace },
    );
    expect(composed.status).toBe("applied");
    expect(groups).toHaveLength(2);
    expect(seen.slice(2)).toEqual([titles, [{ locked: "1" }]]);
  });

  it("requires every anchor key before the body and checks the FK target of a structured write", async () => {
    const db = await openAntiTodoClone("anchor_keys");
    activeDb = db;
    const seeded = await seedProposalAndBatch(db.migrator, db.web);
    const scope = asTenant(seeded.tenantId, seeded.userId);
    let bodies = 0;
    const write = (ids: readonly string[], target: string) =>
      sqlTransition(lineAnchorGraph, {
        name: "anchor.write",
        scopes: ["tenant"],
        touchesTables: ["proposal_lines"],
        output: okShape,
        locks: () => [
          {
            kind: "lockPeers",
            table: "proposals",
            strength: "FOR NO KEY UPDATE",
            keys: ids.map((id) => ({ id })),
          },
        ],
        execute: async ({ runEffect, lockedRows }) => {
          bodies++;
          expect(lockedRows).toEqual([[{ locked: "1" }]]);
          await runEffect({
            kind: "update",
            table: "proposal_lines",
            where: { proposal_id: target, id: seeded.line1Id },
            set: { description: "verified" },
          });
          return { kind: "applied", value: { ok: true } };
        },
      });
    for (const ids of [[ID_UNKNOWN], [seeded.proposalId, ID_UNKNOWN]]) {
      await expectAsyncInvariantCode(
        () => apply(db.web, write(ids, seeded.proposalId), scope, {}),
        "PGCANON_ANCHOR_LOCK_CARDINALITY",
      );
      await expectAsyncInvariantCode(
        () => atomic(db.web, scope, [[write(ids, seeded.proposalId), {}]]),
        "PGCANON_ANCHOR_LOCK_CARDINALITY",
      );
    }
    expect(bodies).toBe(0);
    await expectAsyncInvariantCode(
      () => apply(db.web, write([seeded.otherProposalId], seeded.proposalId), scope, {}),
      "PGCANON_MISSING_ANCHOR_LOCK",
    );
    const result = await apply(
      db.web,
      write([seeded.proposalId, seeded.proposalId], seeded.proposalId),
      scope,
      {},
    );
    expect(result.status).toBe("applied");
    expect(bodies).toBe(2);
  });

  it("H4: wired heldLocks rejects FOR SHARE updates and FOR NO KEY UPDATE on unique-key columns at runtime", async () => {
    const db = await openAntiTodoClone("h4");
    activeDb = db;
    const seeded = await seedProposalAndBatch(db.migrator, db.web);
    const scope = asTenant(seeded.tenantId, seeded.userId);

    const shareLockUpdate = sqlTransition(contractGraph, {
      name: "h4.share_lock_update",
      scopes: ["tenant"],
      touchesTables: ["proposals"],
      output: okShape,
      locks: () => [
        {
          kind: "scopeLock",
          table: "proposals",
          where: { id: seeded.proposalId },
          strength: "FOR SHARE",
        },
      ],
      execute: async ({ runEffect }) => {
        await runEffect({
          kind: "update",
          table: "proposals",
          set: { title: "Should fail" },
          where: { id: seeded.proposalId },
        });
        return { kind: "applied", value: { ok: true } };
      },
    });

    await expectAsyncInvariantCode(
      () => apply(db.web, shareLockUpdate, scope, {}),
      "PGCANON_LOCK_STRENGTH_TOO_WEAK",
    );

    const weakUniqueKeyUpdate = sqlTransition(contractGraph, {
      name: "h4.weak_unique_key_update",
      scopes: ["tenant"],
      touchesTables: ["proposal_lines"],
      output: okShape,
      locks: () => [
        {
          kind: "scopeLock",
          table: "proposal_lines",
          where: { id: seeded.line1Id },
          strength: "FOR NO KEY UPDATE",
        },
      ],
      execute: async ({ runEffect }) => {
        await runEffect({
          kind: "update",
          table: "proposal_lines",
          set: { position: 99 },
          where: { id: seeded.line1Id },
        });
        return { kind: "applied", value: { ok: true } };
      },
    });

    await expectAsyncInvariantCode(
      () => apply(db.web, weakUniqueKeyUpdate, scope, {}),
      "PGCANON_LOCK_STRENGTH_TOO_WEAK",
    );

    // Positive control: holding FOR UPDATE on proposal_lines permits updating unique-key column `position`.
    const strongUniqueKeyUpdate = sqlTransition(contractGraph, {
      name: "h4.strong_unique_key_update",
      scopes: ["tenant"],
      touchesTables: ["proposal_lines"],
      output: okShape,
      locks: () => [
        {
          kind: "scopeLock",
          table: "proposal_lines",
          where: { id: seeded.line1Id },
          strength: "FOR UPDATE",
        },
      ],
      execute: async ({ runEffect }) => {
        await runEffect({
          kind: "update",
          table: "proposal_lines",
          set: { position: 99 },
          where: { id: seeded.line1Id },
        });
        return { kind: "applied", value: { ok: true } };
      },
    });

    const ok = await apply(db.web, strongUniqueKeyUpdate, scope, {});
    expect(ok.status).toBe("applied");
  });
});

describe("Cycle 2 Slice 1 unit regressions", () => {
  const scope = asTenant(TENANT_ID, USER_ID);

  it("reports a committed command as replayed even if the replay's cleanup ROLLBACK loses its connection", async () => {
    // Attempt 0 commits but its reply is lost; attempt 1 finds the receipt, then loses its
    // connection while rolling back its own (read-only) work.
    const lost = (): Error => new Error("Connection terminated unexpectedly");
    const world = () => {
      let stored: Record<string, unknown> | undefined;
      let inserted: Record<string, unknown> | undefined;
      return makeFakeDriver(async (raw, params, attempt) => {
        const sql = raw.replace(/\/\*[\s\S]*?\*\//g, "").trim();
        if (sql.startsWith("COMMIT")) {
          stored = inserted;
          throw lost();
        }
        if (sql.startsWith("ROLLBACK")) {
          if (attempt > 0) throw lost();
          return { rows: [], rowCount: 0 };
        }
        if (sql.includes("enter_tenant_user")) {
          return {
            rows: [{ now_utc: "2026-01-01T00:00:00.000000Z", actor_role: "owner" }],
            rowCount: 1,
          };
        }
        if (/INSERT INTO .*command_receipts/s.test(sql)) {
          inserted = {
            id: "r1",
            command_fingerprint: params?.[5],
            fingerprint_version: String(params?.[6]),
            outcome_schema_version: String(params?.[7]),
            outcome_json: params?.[8],
          };
          return { rows: [{ id: "r1", outcome_json: params?.[8] }], rowCount: 1 };
        }
        if (/FROM .*command_receipts/s.test(sql)) {
          return { rows: stored !== undefined ? [stored] : [], rowCount: stored ? 1 : 0 };
        }
        return { rows: [{}], rowCount: 1 };
      });
    };
    const keyed = sqlTransition(contractGraph, {
      name: "c2.keyed_replay",
      scopes: ["tenant"],
      touchesTables: ["proposals"],
      output: okShape,
      idempotency: () => ({ key: "K1", canonicalInput: { a: 1 } }),
      execute: async () => ({ kind: "applied", value: { ok: true } }),
    });
    const single = world();
    const applied = await apply(single.driver, keyed, scope, {}, { maxRetries: 1 });
    expect(applied).toMatchObject({ status: "replayed", value: { ok: true } });
    expect(single.destroyed).toEqual([true, true]);
    const steps = world();
    const atomically = await atomic(steps.driver, scope, [[keyed, {}]], { maxRetries: 1 });
    expect(atomically).toMatchObject({ status: "replayed", value: [{ ok: true }] });
    expect(steps.destroyed).toEqual([true, true]);
  });

  it("H1: rejects unawaited and escaped async effects (PGCANON_UNAWAITED_EFFECT / PGCANON_ESCAPED_TRANSACTION)", async () => {
    let releaseQuery: (() => void) | undefined;
    let queryStarted = false;
    let queryCompleted = false;
    const fake = makeFakeDriver(async (sql) => {
      if (sql.includes("app.enter_tenant_user")) {
        return { rows: [{ now_utc: NOW, actor_role: "owner" }], rowCount: 1 };
      }
      if (sql.includes("UPDATE public.proposals")) {
        queryStarted = true;
        await new Promise<void>((resolve) => {
          releaseQuery = resolve;
        });
        queryCompleted = true;
        return { rows: [], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    });

    const unawaited = sqlTransition(contractGraph, {
      name: "c2.unawaited",
      scopes: ["tenant"],
      touchesTables: ["proposals"],
      output: okShape,
      execute: async ({ runEffect }) => {
        void runEffect({
          kind: "update",
          table: "proposals",
          set: { title: "late" },
          where: { id: ID_A },
        });
        return { kind: "applied", value: { ok: true } };
      },
    });

    const runPromise = apply(fake.driver, unawaited, scope, {});
    await new Promise((r) => setTimeout(r, 15));
    expect(queryStarted).toBe(true);
    expect(fake.queries.some((q) => q === "COMMIT" || q === "ROLLBACK")).toBe(false);
    releaseQuery?.();

    await expectAsyncInvariantCode(() => runPromise, "PGCANON_UNAWAITED_EFFECT");
    expect(queryCompleted).toBe(true);
    expect(fake.queries).not.toContain("COMMIT");
    expect(fake.queries).toContain("ROLLBACK");

    let escapedRunEffect:
      | ((effect: Parameters<typeof compileEffect>[1]) => Promise<unknown>)
      | undefined;
    let escapedQueryCte:
      | ((label: string, stages: [], finalSql: string) => Promise<unknown>)
      | undefined;
    const capture = sqlTransition(contractGraph, {
      name: "c2.capture",
      scopes: ["tenant"],
      touchesTables: ["proposals"],
      output: okShape,
      execute: async ({ runEffect, queryCte }) => {
        escapedRunEffect = runEffect;
        escapedQueryCte = queryCte;
        return { kind: "applied", value: { ok: true } };
      },
    });
    const okRes = await apply(fake.driver, capture, scope, {});
    expect(okRes.status).toBe("applied");

    const queriesBefore = fake.queries.length;
    await expectAsyncInvariantCode(
      async () =>
        await escapedRunEffect?.({
          kind: "update",
          table: "proposals",
          set: { title: "escaped" },
          where: { id: ID_A },
        }),
      "PGCANON_ESCAPED_TRANSACTION",
    );
    await expectAsyncInvariantCode(
      async () => await escapedQueryCte?.("escaped_cte", [], "SELECT 1"),
      "PGCANON_ESCAPED_TRANSACTION",
    );
    expect(fake.queries.length).toBe(queriesBefore);

    let escapedReadQuery: ((sql: string) => Promise<unknown>) | undefined;
    const captureLocked = lockedTransition(contractGraph, {
      name: "c2.capture_locked",
      scopes: ["tenant"],
      touchesTables: ["proposals"],
      output: okShape,
      locks: () => [],
      loadState: async ({ read }) => {
        escapedReadQuery = read.query;
        return {};
      },
      decide: () => ({ kind: "notFound" }),
    });
    await apply(fake.driver, captureLocked, scope, {});
    await expectAsyncInvariantCode(
      async () => await escapedReadQuery?.("SELECT 1"),
      "PGCANON_ESCAPED_TRANSACTION",
    );
  });

  it("H3: preserves CommitUnknown across driver.connect() failure, 42501 Forbidden, and role mismatch after uncertain commit", async () => {
    const keyed = sqlTransition(contractGraph, {
      name: "c2.commit_unknown_recovery",
      scopes: ["tenant"],
      requiredRoles: ["owner"],
      touchesTables: ["proposals"],
      output: okShape,
      idempotency: () => ({ key: "c2-h3", canonicalInput: { id: ID_A } }),
      execute: async () => ({ kind: "applied", value: { ok: true } }),
    });

    const makeReconnectFailDriver = () => {
      let connIdx = 0;
      const destroyed: boolean[] = [];
      const driver: PgDriver = {
        async query() {
          return { rows: [], rowCount: 0 };
        },
        async connect(): Promise<PgLeasedConnection> {
          const idx = connIdx;
          connIdx += 1;
          if (idx > 0) {
            throw new Error("pool connect failed");
          }
          return {
            async query<TRow>(sql: string) {
              if (sql.includes("app.enter_tenant_user")) {
                return {
                  command: "SELECT",
                  rows: [{ now_utc: NOW, actor_role: "owner" }] as unknown as readonly TRow[],
                  rowCount: 1,
                };
              }
              if (sql.includes("receipt.insert")) {
                return {
                  command: "INSERT",
                  rows: [{ id: ID_B }] as unknown as readonly TRow[],
                  rowCount: 1,
                };
              }
              if (sql === "COMMIT") {
                throw new Error("Connection terminated unexpectedly");
              }
              return { command: inferCommandTag(sql), rows: [], rowCount: 0 };
            },
            release(destroy?: boolean) {
              destroyed.push(destroy === true);
            },
          };
        },
        async close() {},
      };
      return { driver, destroyed };
    };

    const singleConnFail = makeReconnectFailDriver();
    const res1 = await apply(singleConnFail.driver, keyed, scope, {}, { maxRetries: 1 });
    expect(res1.status === "rejected" && res1.reason).toEqual({ kind: "CommitUnknown" });
    expect(singleConnFail.destroyed).toEqual([true]);

    const atomicConnFail = makeReconnectFailDriver();
    const res2 = await atomic(atomicConnFail.driver, scope, [[keyed as never, {}]], {
      maxRetries: 1,
    });
    expect(res2.status === "rejected" && res2.reason).toEqual({ kind: "CommitUnknown" });
    expect(atomicConnFail.destroyed).toEqual([true]);

    const makeForbiddenAfterDropDriver = (mode: "42501" | "role_mismatch") =>
      makeFakeDriver(async (sql, _params, attempt) => {
        if (attempt === 0) {
          if (sql.includes("app.enter_tenant_user")) {
            return { rows: [{ now_utc: NOW, actor_role: "owner" }], rowCount: 1 };
          }
          if (sql.includes("receipt.insert")) {
            return { rows: [{ id: ID_B }], rowCount: 1 };
          }
          if (sql === "COMMIT") {
            throw new Error("Connection terminated unexpectedly");
          }
          return { rows: [], rowCount: 0 };
        }
        if (sql.includes("app.enter_tenant_user")) {
          if (mode === "42501") {
            throw Object.assign(
              new Error("new row violates row-level security policy for table proposals"),
              { code: "42501" },
            );
          }
          return { rows: [{ now_utc: NOW, actor_role: "member" }], rowCount: 1 };
        }
        return { rows: [], rowCount: 0 };
      });

    const single42501 = makeForbiddenAfterDropDriver("42501");
    const r42501 = await apply(single42501.driver, keyed, scope, {}, { maxRetries: 1 });
    expect(r42501.status === "rejected" && r42501.reason).toEqual({ kind: "CommitUnknown" });

    const atomic42501 = makeForbiddenAfterDropDriver("42501");
    const ar42501 = await atomic(atomic42501.driver, scope, [[keyed as never, {}]], {
      maxRetries: 1,
    });
    expect(ar42501.status === "rejected" && ar42501.reason).toEqual({ kind: "CommitUnknown" });

    const singleRole = makeForbiddenAfterDropDriver("role_mismatch");
    const rRole = await apply(singleRole.driver, keyed, scope, {}, { maxRetries: 1 });
    expect(rRole.status === "rejected" && rRole.reason).toEqual({ kind: "CommitUnknown" });

    const atomicRole = makeForbiddenAfterDropDriver("role_mismatch");
    const arRole = await atomic(atomicRole.driver, scope, [[keyed as never, {}]], {
      maxRetries: 1,
    });
    expect(arRole.status === "rejected" && arRole.reason).toEqual({ kind: "CommitUnknown" });
  });

  it("H5/H6/M1/L2: sorts same-table scopeLocks canonically, maps lockedRows in declared order, handles reused lock refs, and refreshes step i>0 with effectiveScope", async () => {
    const lockA = {
      kind: "scopeLock" as const,
      table: "proposals",
      where: { id: ID_A },
      selectColumns: ["id"],
    };
    const lockB = {
      kind: "scopeLock" as const,
      table: "proposals",
      where: { id: ID_B },
      selectColumns: ["id"],
    };
    const orderAB = planLockOrderWithIndices(contractGraph, [lockA, lockB]);
    const orderBA = planLockOrderWithIndices(contractGraph, [lockB, lockA]);
    expect(orderAB.map((x) => x.lock)).toEqual([lockA, lockB]);
    expect(orderBA.map((x) => x.lock)).toEqual([lockA, lockB]);
    expect(orderBA.map((x) => x.originalIndex)).toEqual([1, 0]);

    // Standalone apply() returns lockedRows in declared order even when advisoryLock is hoisted first.
    const seenApplyRows: (readonly Readonly<Record<string, string | null>>[])[] = [];
    const orderedTr = sqlTransition(contractGraph, {
      name: "c2.declared_lock_order",
      scopes: ["tenant"],
      touchesTables: ["proposals"],
      output: okShape,
      locks: () => [
        {
          kind: "scopeLock",
          table: "proposals",
          where: { id: ID_A },
          selectColumns: ["id"],
        },
        { kind: "advisoryLock", key: "adv-key" },
      ],
      execute: async ({ lockedRows }) => {
        seenApplyRows.push(...lockedRows);
        return { kind: "applied", value: { ok: true } };
      },
    });
    const fakeOrder = makeFakeDriver(async (sql) => {
      if (sql.includes("app.enter_tenant_user")) {
        return { rows: [{ now_utc: NOW, actor_role: "owner" }], rowCount: 1 };
      }
      if (sql.includes("pg_advisory_xact_lock")) {
        return { rows: [{ pg_advisory_xact_lock: "" }], rowCount: 1 };
      }
      if (sql.includes("FROM public.proposals")) {
        return { rows: [{ id: ID_A }], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    });
    const applyRes = await apply(fakeOrder.driver, orderedTr, scope, {});
    expect(applyRes.status).toBe("applied");
    expect(seenApplyRows).toEqual([[{ id: ID_A }], [{ pg_advisory_xact_lock: "" }]]);

    // Reused identical lock descriptor reference across two atomic steps + effectiveScope refresh check.
    const sharedLock = {
      kind: "scopeLock" as const,
      table: "proposals",
      where: { id: ID_A },
      selectColumns: ["id"],
    };
    const capturedStepRows: unknown[] = [];
    const entryRequiredRoles: (readonly string[] | undefined)[] = [];
    const step0 = sqlTransition(contractGraph, {
      name: "c2.shared_ref_0",
      scopes: ["tenant"],
      requiredRoles: ["owner"],
      touchesTables: ["proposals"],
      output: okShape,
      locks: () => [sharedLock],
      execute: async ({ lockedRows }) => {
        capturedStepRows.push(lockedRows);
        return { kind: "applied", value: { ok: true } };
      },
    });
    const step1 = sqlTransition(contractGraph, {
      name: "c2.shared_ref_1",
      scopes: ["tenant"],
      requiredRoles: ["owner"],
      touchesTables: ["proposals"],
      output: okShape,
      locks: () => [sharedLock],
      execute: async ({ lockedRows, scope: stepScope }) => {
        capturedStepRows.push(lockedRows);
        entryRequiredRoles.push(stepScope.kind === "tenant" ? stepScope.requiredRoles : undefined);
        return { kind: "applied", value: { ok: true } };
      },
    });
    const fakeAtomic = makeFakeDriver(async (sql) => {
      if (sql.includes("app.enter_tenant_user")) {
        return { rows: [{ now_utc: NOW, actor_role: "owner" }], rowCount: 1 };
      }
      if (sql.includes("FROM public.proposals")) {
        const slots = sql.includes("__pgcanon_slots") ? { __pgcanon_slots: "[1,2]" } : {};
        return { rows: [{ id: ID_A, ...slots }], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    });
    const atomicRes = await atomic(fakeAtomic.driver, scope, [
      [step0 as never, {}],
      [step1 as never, {}],
    ]);
    expect(atomicRes.status).toBe("applied");
    expect(capturedStepRows).toEqual([[[{ id: ID_A }]], [[{ id: ID_A }]]]);
    expect(entryRequiredRoles).toEqual([["owner"]]);
  });

  it("binds structured FK checks to the acquired rows across grouped requests and prevents reparenting to an unlocked key", async () => {
    const fake = makeFakeDriver(async (sql) => {
      if (sql.includes("app.enter_tenant_user"))
        return { rows: [{ now_utc: NOW, actor_role: "owner" }], rowCount: 1 };
      if (sql.includes("FROM public.proposals")) {
        expect(sql).toContain("FOR NO KEY UPDATE OF t");
        return {
          rows: [{ id: ID_A, tenant_id: TENANT_ID, __pgcanon_slots: "[1,2,3]" }],
          rowCount: 1,
        };
      }
      return { rows: [], rowCount: 0 };
    });
    const lock = {
      kind: "scopeLock" as const,
      table: "proposals",
      where: { id: ID_A },
      selectColumns: ["id"],
    };
    let reads = 0;
    const attempts = [
      {
        kind: "insert",
        table: "proposal_lines",
        values: {
          get proposal_id() {
            return ++reads === 1 ? ID_B : ID_A;
          },
        },
      },
      {
        kind: "insertMany",
        table: "proposal_lines",
        columns: ["proposal_id"],
        rows: [{ proposal_id: ID_A }, { proposal_id: ID_B }],
      },
      {
        kind: "update",
        table: "proposal_lines",
        where: { id: USER_ID, proposal_id: ID_A },
        set: { proposal_id: ID_B },
      },
      { kind: "delete", table: "proposal_lines", where: { id: USER_ID, proposal_id: ID_B } },
    ] as const;
    for (const effect of attempts) {
      const step = sqlTransition(lineAnchorGraph, {
        name: "anchor.effects",
        scopes: ["tenant"],
        touchesTables: ["proposal_lines"],
        output: okShape,
        locks: () => [
          lock,
          {
            kind: "lockPeers",
            table: "proposals",
            strength: "FOR NO KEY UPDATE",
            keys: [{ id: ID_A }, { id: ID_A }],
          },
        ],
        execute: async ({ runEffect, lockedRows }) => {
          expect(lockedRows).toEqual([[{ id: ID_A }], [{ locked: "1" }]]);
          await runEffect(effect).catch(() => {});
          return { kind: "applied", value: { ok: true } };
        },
      });
      await expectAsyncInvariantCode(
        () => apply(fake.driver, step, scope, {}),
        "PGCANON_MISSING_ANCHOR_LOCK",
      );
    }
    expect(reads).toBe(1);
    expect(
      fake.queries.some((sql) => sql.includes("public.proposal_lines") || sql === "COMMIT"),
    ).toBe(false);
  });

  it("rejects incompatible same-table requests before sending any lock and empty held locks before UPDATE", async () => {
    const fake = makeFakeDriver(async (sql) =>
      sql.includes("app.enter_tenant_user")
        ? { rows: [{ now_utc: NOW, actor_role: "owner" }], rowCount: 1 }
        : { rows: [], rowCount: 0 },
    );
    const step = (strength: "FOR SHARE" | "FOR UPDATE", write = false) =>
      sqlTransition(contractGraph, {
        name: "group.incompatible",
        scopes: ["tenant"],
        touchesTables: ["proposals"],
        output: okShape,
        locks: () => [{ kind: "lockPeers", table: "proposals", keys: [{ id: ID_A }], strength }],
        execute: async ({ runEffect }) => {
          if (write)
            await runEffect({
              kind: "update",
              table: "proposals",
              where: { id: ID_A },
              set: { title: "no" },
            });
          return { kind: "applied", value: { ok: true } };
        },
      });
    await expectAsyncInvariantCode(
      () =>
        atomic(fake.driver, scope, [
          [step("FOR SHARE"), {}],
          [step("FOR UPDATE"), {}],
        ]),
      "PGCANON_SPLIT_TABLE_LOCK",
    );
    expect(fake.queries.some((sql) => sql.includes("FROM public.proposals"))).toBe(false);
    await expectAsyncInvariantCode(
      () => apply(fake.driver, step("FOR UPDATE", true), scope, {}),
      "PGCANON_ANCHOR_LOCK_CARDINALITY",
    );
    expect(fake.queries.some((sql) => sql.includes("UPDATE public.proposals"))).toBe(false);
  });

  it("H4 & L1: blocks incompatible SERIALIZABLE footprint/advisory mixing and enforces footprint under invite scope", async () => {
    const tenants = contractGraph.tables["tenants"];
    const exportBatches = contractGraph.tables["export_batches"];
    const proposals = contractGraph.tables["proposals"];
    if (tenants === undefined || exportBatches === undefined || proposals === undefined) {
      throw new Error("Expected contractGraph tables");
    }
    const fpGraph = defineGraph({
      tenants,
      tenant_members: defineTable("tenant_members", {
        scope: { kind: "tenant" },
        lifecycle: { kind: "mutable" },
        columns: { tenant_id: col.uuid(), user_id: col.uuid(), role: col.text() },
        primaryKey: ["tenant_id", "user_id"],
        grants: { app_web: { select: true, insert: true } },
      }),
      export_batches: exportBatches,
      proposals,
    }).invariants([
      {
        kind: "counterOnAnchor",
        name: "owner_cnt",
        anchorTable: "tenants",
        counterColumn: "owner_count",
        sourceTable: "tenant_members",
        ownerRole: "invariant_owner",
        triggerName: "trg_owner_cnt",
        constraintName: "tenants_owner_pos",
        readPredicateSql: "owner_count >= 1",
        recomputeSql: "SELECT 1",
      },
      {
        kind: "footprint",
        name: "export_seal",
        anchor: "advisory:pgcanon:seal:<tenant_id>",
        covers: ["export_batches"],
        errorCode: "busy",
      },
    ]);

    const serFootprint = sqlTransition(fpGraph, {
      name: "c2.ser_fp",
      scopes: ["tenant"],
      isolation: "SERIALIZABLE",
      touchesTables: ["export_batches"],
      output: okShape,
      execute: async () => ({ kind: "applied", value: { ok: true } }),
    });
    const fake = makeFakeDriver(async (sql) =>
      sql.includes("app.enter_tenant_user")
        ? { rows: [{ now_utc: NOW, actor_role: "owner" }], rowCount: 1 }
        : { rows: [], rowCount: 0 },
    );
    await expectAsyncInvariantCode(
      () => atomic(fake.driver, scope, [[serFootprint as never, {}]]),
      "PGCANON_ATOMIC_ISOLATION_CONFLICT",
    );

    const rcAdvisory = sqlTransition(fpGraph, {
      name: "c2.rc_adv",
      scopes: ["tenant"],
      touchesTables: ["proposals"],
      output: okShape,
      locks: () => [{ kind: "advisoryLock", key: "some-lock" }],
      execute: async () => ({ kind: "applied", value: { ok: true } }),
    });
    const serPlain = sqlTransition(fpGraph, {
      name: "c2.ser_plain",
      scopes: ["tenant"],
      isolation: "SERIALIZABLE",
      touchesTables: ["proposals"],
      output: okShape,
      execute: async () => ({ kind: "applied", value: { ok: true } }),
    });
    await expectAsyncInvariantCode(
      () =>
        atomic(fake.driver, scope, [
          [rcAdvisory as never, {}],
          [serPlain as never, {}],
        ]),
      "PGCANON_ATOMIC_ISOLATION_CONFLICT",
    );

    // Opus L1: invite scope exempts counterOnAnchor, NOT footprint!
    const inviteCounter = sqlTransition(fpGraph, {
      name: "c2.inv_counter",
      scopes: ["invite"],
      touchesTables: ["tenant_members"],
      output: okShape,
      execute: async () => ({ kind: "applied", value: { ok: true } }),
    });
    expect(() =>
      assertCounterAnchorsLocked(inviteCounter as never, [], "invite", { tenantId: TENANT_ID }),
    ).not.toThrow();

    const inviteFootprint = sqlTransition(fpGraph, {
      name: "c2.inv_fp",
      scopes: ["invite"],
      touchesTables: ["export_batches"],
      output: okShape,
      execute: async () => ({ kind: "applied", value: { ok: true } }),
    });
    expectInvariantCode(
      () =>
        assertCounterAnchorsLocked(inviteFootprint as never, [], "invite", { tenantId: TENANT_ID }),
      "PGCANON_MISSING_FOOTPRINT_ANCHOR",
    );
  });

  it("Opus M2 & Astra M1: bans sibling CTE WAW, preserves multi-word/typmod/secondary casts, and keeps multiline literals intact", () => {
    expectInvariantCode(
      () =>
        compileCteStatement(
          contractGraph,
          "c2.waw",
          [
            {
              name: "w1",
              writesTable: "proposals",
              readsTables: [],
              sql: "UPDATE public.proposals SET title = 'a' RETURNING id",
            },
            {
              name: "w2",
              writesTable: "proposals",
              readsTables: [],
              sql: "UPDATE public.proposals SET title = 'b' RETURNING id",
            },
          ],
          "SELECT id FROM w2",
        ),
      "PGCANON_SIBLING_CTE_WRITE_CONFLICT",
    );

    const compiled = compileCteStatement(
      contractGraph,
      "c2.casts_and_literals",
      [
        {
          name: "s1",
          readsTables: [],
          sql: "SELECT $1::double precision AS d, $2::numeric(10,2) AS n, $3::text AS u,\n'line1\nline2' AS txt,\n$$dl1\ndl2$$ AS dlr",
          params: [
            { value: 1.5, pgType: "double precision" },
            { value: "12.34", pgType: "numeric(10,2)" },
            { value: ID_A, pgType: "uuid" },
          ],
        },
      ],
      "SELECT d, n, u, txt, dlr FROM s1",
    );
    expect(compiled.sql).toContain("$1::double precision AS d");
    expect(compiled.sql).toContain("$2::numeric(10,2) AS n");
    expect(compiled.sql).toContain("($3::uuid)::text AS u");
    expect(compiled.sql).toContain("'line1\nline2' AS txt");
    expect(compiled.sql).toContain("$$dl1\ndl2$$ AS dlr");
    expect(compiled.sql).toContain("  'line1\nline2' AS txt");
  });

  it("Astra M6 & Opus L3: skips StaleVersion on empty OCC update and rejects DELETE/reconcileChildren under FOR SHARE", async () => {
    const emptyOcc = sqlTransition(contractGraph, {
      name: "c2.empty_occ",
      scopes: ["tenant"],
      touchesTables: ["proposals"],
      output: okShape,
      execute: async ({ runEffect }) => {
        const rows = await runEffect({
          kind: "update",
          table: "proposals",
          set: { title: undefined },
          where: { id: ID_A },
          expectedVersion: { column: "version", value: 1 },
        });
        expect(rows).toEqual([]);
        return { kind: "applied", value: { ok: true } };
      },
    });
    const fake = makeFakeDriver(async (sql) =>
      sql.includes("app.enter_tenant_user")
        ? { rows: [{ now_utc: NOW, actor_role: "owner" }], rowCount: 1 }
        : { rows: [], rowCount: 0 },
    );
    const res = await apply(fake.driver, emptyOcc, scope, {});
    expect(res.status).toBe("applied");

    expectInvariantCode(
      () =>
        compileEffect(
          contractGraph,
          { kind: "delete", table: "proposal_lines", where: { id: ID_A } },
          scope,
          { tenantId: TENANT_ID, userId: USER_ID },
          "c2.del_share",
          [
            {
              kind: "scopeLock",
              table: "proposal_lines",
              where: { id: ID_A },
              strength: "FOR SHARE",
            },
          ],
        ),
      "PGCANON_LOCK_STRENGTH_TOO_WEAK",
    );

    expectInvariantCode(
      () =>
        compileEffect(
          contractGraph,
          {
            kind: "reconcileChildren",
            table: "proposal_lines",
            parentKey: { proposal_id: ID_A },
            idColumn: "id",
            columns: [
              "position",
              "description",
              "qty_fixed4",
              "unit_price_minor",
              "line_total_minor",
            ],
            rows: [],
          },
          scope,
          { tenantId: TENANT_ID, userId: USER_ID },
          "c2.rec_share",
          [
            {
              kind: "scopeLock",
              table: "proposal_lines",
              where: { id: ID_A },
              strength: "FOR SHARE",
            },
          ],
        ),
      "PGCANON_LOCK_STRENGTH_TOO_WEAK",
    );
  });
});

describe("Cycle 2 Slice 1 live PG 18 regressions", () => {
  let activeDb: Awaited<ReturnType<typeof openAntiTodoClone>> | undefined;

  afterEach(async () => {
    if (activeDb !== undefined) {
      await activeDb.cleanup();
      activeDb = undefined;
    }
  });

  it("rolls back unawaited runEffect and returns declared lockedRows order in standalone apply()", async () => {
    const db = await openAntiTodoClone("c2_s1");
    activeDb = db;
    const userRes = await db.migrator.query<{ readonly id: string }>(
      "INSERT INTO public.users (email, name) VALUES ('c2s1@example.com', 'C2 S1') RETURNING id::text AS id",
    );
    const userId = userRes.rows[0]?.id ?? "";
    const conn = await db.web.connect();
    let tenantId = "";
    try {
      await conn.query("BEGIN");
      await conn.query("SELECT now_utc FROM app.enter_user($1::uuid)", [userId]);
      const tRes = await conn.query<{ readonly tenant_id: string }>(
        "SELECT tenant_id::text AS tenant_id FROM app.create_tenant('C2 S1 Co', NULL)",
      );
      tenantId = tRes.rows[0]?.tenant_id ?? "";
      await conn.query("COMMIT");
    } catch (error) {
      await conn.query("ROLLBACK").catch(() => {});
      throw error;
    } finally {
      conn.release();
    }
    const pRes = await db.migrator.query<{ readonly id: string }>(
      `INSERT INTO public.proposals (tenant_id, customer_code, title, status, version, total_minor, credited_minor, created_by)
       VALUES ($1::uuid, 'C1', 'Original', 'draft', 1, 100, 0, $2::uuid) RETURNING id::text AS id`,
      [tenantId, userId],
    );
    const proposalId = pRes.rows[0]?.id ?? "";
    const scope = asTenant(tenantId, userId);

    const unawaitedDb = sqlTransition(contractGraph, {
      name: "c2.live_unawaited",
      scopes: ["tenant"],
      touchesTables: ["proposals"],
      output: okShape,
      execute: async ({ runEffect }) => {
        void runEffect({
          kind: "update",
          table: "proposals",
          set: { title: "ShouldRollback" },
          where: { id: proposalId },
        });
        return { kind: "applied", value: { ok: true } };
      },
    });
    await expectAsyncInvariantCode(
      () => apply(db.web, unawaitedDb, scope, {}),
      "PGCANON_UNAWAITED_EFFECT",
    );
    const check = await db.migrator.query<{ readonly title: string }>(
      "SELECT title FROM public.proposals WHERE id = $1::uuid",
      [proposalId],
    );
    expect(check.rows[0]?.title).toBe("Original");

    let observedRows: readonly (readonly Readonly<Record<string, string | null>>[])[] = [];
    const orderedLive = sqlTransition(contractGraph, {
      name: "c2.live_declared_locks",
      scopes: ["tenant"],
      touchesTables: ["proposals"],
      output: okShape,
      locks: () => [
        {
          kind: "scopeLock",
          table: "proposals",
          where: { id: proposalId },
          selectColumns: ["title"],
        },
        { kind: "advisoryLock", key: "c2-live-adv" },
      ],
      execute: async ({ lockedRows }) => {
        observedRows = lockedRows;
        return { kind: "applied", value: { ok: true } };
      },
    });
    const ok = await apply(db.web, orderedLive, scope, {});
    expect(ok.status).toBe("applied");
    expect(observedRows[0]?.[0]?.["title"]).toBe("Original");
    expect(observedRows[1]?.[0]).toHaveProperty("pg_advisory_xact_lock");
  });
});
