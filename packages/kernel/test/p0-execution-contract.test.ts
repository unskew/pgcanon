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

import { afterEach, describe, expect, inject, it } from "vitest";
import { assertReadOnlySql } from "../src/compile-cte.js";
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
  isPgCanonInvariantError,
  lockedTransition,
  outputShape,
  type PgDriver,
  type PgLeasedConnection,
  planLockOrder,
  sqlTransition,
  unsafeSql,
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

function expectInvariantCode(fn: () => unknown, code: string): void {
  try {
    fn();
    expect.unreachable(`Expected PgCanonInvariantError(${code})`);
  } catch (err) {
    expect(isPgCanonInvariantError(err) && err.code === code, `Got: ${String(err)}`).toBe(true);
  }
}

async function expectAsyncInvariantCode(fn: () => Promise<unknown>, code: string): Promise<void> {
  try {
    await fn();
    expect.unreachable(`Expected PgCanonInvariantError(${code})`);
  } catch (err) {
    expect(isPgCanonInvariantError(err) && err.code === code, `Got: ${String(err)}`).toBe(true);
  }
}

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
