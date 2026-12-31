/**
 * Core invariant: Pure zero-DB unit tests for the Iteration 3 `Transition`
 * compiler, fail-closed AST assertions, lock strength/order planning,
 * `lockPeers`, `reconcileChildren` (`three-step` & PG 18 `merge`),
 * `definerTransition` validation, sync `decide()` enforcement, `outputShape`
 * wire round-tripping, and operation-owned executor failure/retry/preview
 * semantics against an in-memory fake `PgDriver`.
 */

import { classifyInsufficientPrivilege, isConnectionLossError } from "@pgcanon/core";
import {
  compareCodePoints,
  isSecurityBreachError,
  type PgReplicaRoutingDriver,
} from "@pgcanon/core/internal";
import { computeCommandFingerprint } from "@pgcanon/tx/internal";
import { describe, expect, it } from "vitest";
import { assertCounterAnchorsLocked, resolveReceiptStore } from "../src/exec-transition-core.js";
import {
  apply,
  asSystem,
  asTenant,
  asUser,
  asWorker,
  atomic,
  can,
  canApply,
  canonicalJsonStringify,
  codecs,
  col,
  compileCteStatement,
  compileEffect,
  compileLockStatement,
  defineGraph,
  definerTransition,
  defineTable,
  deriveLockStrength,
  expr,
  isPgCanonInvariantError,
  isPgDatabaseError,
  lockedTransition,
  nullableField,
  outputShape,
  type PgDriver,
  type PgLeasedConnection,
  planLockOrder,
  preview,
  run as runProjection,
  type SqlTraceEvent,
  sqlTransition,
  unsafeSql,
} from "../src/index.js";
import { defineProjection } from "../src/projection.js";
import { validateStandardSchema } from "../src/standard-schema.js";
import { expectAsyncInvariantCode, expectInvariantCode } from "./expect-invariant.js";

const TENANT_ID = "01950000-0000-7000-8000-000000000001";
const USER_ID = "01950000-0000-7000-8000-000000000002";
const ID_A = "01950000-0000-7000-8000-000000000010";
const ID_B = "01950000-0000-7000-8000-000000000020";

const testGraph = defineGraph({
  tenants: defineTable("tenants", {
    scope: { kind: "tenant", tenantKey: "id" },
    lifecycle: { kind: "mutable" },
    columns: {
      id: col.uuid().default(),
      name: col.text(),
      owner_count: col.integer().default(),
    },
    primaryKey: ["id"],
    checks: [{ name: "tenants_last_owner", expression: "owner_count >= 1" }],
    grants: { app_web: { select: true, update: ["name"] } },
  }),
  tenant_members: defineTable("tenant_members", {
    scope: { kind: "tenant" },
    lifecycle: { kind: "mutable" },
    columns: {
      tenant_id: col.uuid(),
      user_id: col.uuid(),
      role: col.enum("owner", "member", "viewer"),
    },
    primaryKey: ["tenant_id", "user_id"],
    foreignKeys: [
      {
        name: "tm_tenant_fk",
        columns: ["tenant_id"],
        referencesTable: "tenants",
        referencesColumns: ["id"],
        onDelete: "CASCADE",
      },
    ],
    grants: { app_web: { select: true, insert: true, update: ["role"], delete: true } },
  }),
  ledger_accounts: defineTable("ledger_accounts", {
    scope: { kind: "tenant" },
    lifecycle: { kind: "softArchivable", archivedAtColumn: "archived_at" },
    columns: {
      tenant_id: col.uuid(),
      id: col.uuid().default(),
      code: col.text(),
      currency: col.text(),
      archived_at: col.timestamptz().nullable(),
    },
    primaryKey: ["tenant_id", "id"],
    uniques: [
      { name: "la_tenant_id_currency_unique", columns: ["tenant_id", "id", "currency"] },
      { name: "la_tenant_code_unique", columns: ["tenant_id", "code"] },
    ],
    foreignKeys: [
      {
        name: "la_tenant_fk",
        columns: ["tenant_id"],
        referencesTable: "tenants",
        referencesColumns: ["id"],
        onDelete: "RESTRICT",
      },
    ],
    grants: { app_web: { select: true, update: ["code", "archived_at"] } },
  }),
  ledger_entries: defineTable("ledger_entries", {
    scope: { kind: "tenant" },
    lifecycle: { kind: "appendOnly" },
    columns: {
      tenant_id: col.uuid(),
      id: col.uuid().default(),
      account_id: col.uuid(),
      amount_minor: col.bigint(),
      currency: col.text(),
    },
    primaryKey: ["tenant_id", "id"],
    foreignKeys: [
      {
        name: "le_account_fk",
        columns: ["tenant_id", "account_id", "currency"],
        referencesTable: "ledger_accounts",
        referencesColumns: ["tenant_id", "id", "currency"],
        onDelete: "RESTRICT",
      },
    ],
    grants: { app_web: { select: true, insert: true } },
  }),
  outbox_messages: defineTable("outbox_messages", {
    scope: { kind: "sink" },
    lifecycle: {
      kind: "queue",
      claimable: true,
      retentionDays: 30,
      ageColumn: "created_at",
      mutableDeliveryColumns: ["status"],
      pruneFunction: "app.prune_outbox",
    },
    columns: {
      tenant_id: col.uuid(),
      id: col.uuid().default(),
      topic: col.text(),
      payload_json: col.jsonb(),
      status: col.enum("pending", "delivered").default(),
      created_at: col.timestamptz().default(),
    },
    primaryKey: ["tenant_id", "id"],
    grants: { app_web: { insert: ["tenant_id", "topic", "payload_json"] } },
  }),
  tile_dirty_outbox: defineTable("tile_dirty_outbox", {
    scope: { kind: "world", readPolicy: "public", writeBoundary: "definerOnly" },
    lifecycle: {
      kind: "queue",
      claimable: true,
      mode: "coalescing",
      revColumn: "dirty_rev",
      retentionDays: 30,
      ageColumn: "updated_at",
      mutableDeliveryColumns: ["status"],
      pruneFunction: "app.prune_tile_dirty",
    },
    columns: {
      region_key: col.text(),
      slot: col.integer(),
      dirty_rev: col.bigint().default(),
      status: col.enum("pending", "processing", "done"),
      updated_at: col.timestamptz().default(),
    },
    primaryKey: ["region_key", "slot"],
    grants: {
      app_web: { select: true },
      app_worker: { select: true, update: ["status"] },
    },
  }),
  proposals: defineTable("proposals", {
    scope: { kind: "tenant" },
    lifecycle: { kind: "mutable" },
    columns: {
      tenant_id: col.uuid(),
      id: col.uuid().default(),
      title: col.text(),
      notes: col.text().nullable(),
      version: col.integer().default(),
      updated_at: col.timestamptz().default(),
    },
    primaryKey: ["tenant_id", "id"],
    foreignKeys: [
      {
        name: "p_tenant_fk",
        columns: ["tenant_id"],
        referencesTable: "tenants",
        referencesColumns: ["id"],
        onDelete: "RESTRICT",
      },
    ],
    grants: { app_web: { select: true, update: ["title", "notes", "version", "updated_at"] } },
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
      line_total_minor: col.bigint(),
    },
    primaryKey: ["tenant_id", "id"],
    uniques: [
      {
        name: "proposal_lines_position_unique",
        columns: ["tenant_id", "proposal_id", "position"],
        deferrable: "IMMEDIATE",
      },
    ],
    foreignKeys: [
      {
        name: "pl_proposal_fk",
        columns: ["tenant_id", "proposal_id"],
        referencesTable: "proposals",
        referencesColumns: ["tenant_id", "id"],
        onDelete: "CASCADE",
      },
    ],
    grants: { app_web: { select: true, insert: true, update: true, delete: true } },
  }),
  envoys: defineTable("envoys", {
    scope: { kind: "world", readPolicy: "public", writeBoundary: "definerOnly" },
    lifecycle: { kind: "mutable" },
    columns: { id: col.uuid(), name: col.text() },
    primaryKey: ["id"],
    grants: { app_web: { select: true } },
  }),
  polities: defineTable("polities", {
    scope: { kind: "world", readPolicy: "public", writeBoundary: "definerOnly" },
    lifecycle: { kind: "mutable" },
    columns: { code: col.text(), treasury_minor: col.bigint() },
    primaryKey: ["code"],
    grants: { app_web: { select: true } },
  }),
})
  .lockOrder(["tenants", "envoys", "polities", "proposals"])
  .invariants([
    {
      kind: "counterOnAnchor",
      name: "tenant_owner_count",
      anchorTable: "tenants",
      counterColumn: "owner_count",
      sourceTable: "tenant_members",
      ownerRole: "invariant_owner",
      triggerName: "trg_tenant_owner_count",
      constraintName: "tenants_last_owner",
      readPredicateSql: "owner_count >= 1",
      recomputeSql: "SELECT count(*) FROM public.tenant_members WHERE role = 'owner'",
    },
  ])
  .functions([
    {
      schema: "app",
      name: "create_tenant",
      argTypes: ["text", "uuid"],
      owner: "invariant_owner",
      securityDefiner: true,
      searchPath: ["pg_catalog", "app", "pg_temp"],
      executeRoles: ["app_web"],
    },
    {
      schema: "app",
      name: "not_definer_helper",
      argTypes: ["text"],
      owner: "migrator",
      securityDefiner: false,
      searchPath: ["pg_catalog", "app", "pg_temp"],
      executeRoles: ["app_web"],
    },
  ]);

describe("Iteration 3: write compiler, lock planner & fail-closed AST assertions", () => {
  it("derives lock strength from PK and non-partial unique indexes", () => {
    const accounts = testGraph.tables["ledger_accounts"];
    expect(accounts).toBeDefined();
    if (!accounts) return;

    expect(deriveLockStrength(accounts, "read")).toBe("FOR SHARE");
    expect(deriveLockStrength(accounts, "queueClaim")).toBe("FOR NO KEY UPDATE SKIP LOCKED");
    expect(deriveLockStrength(accounts, "delete")).toBe("FOR UPDATE");
    // Updating non-key column -> FOR NO KEY UPDATE
    expect(deriveLockStrength(accounts, "update", ["archived_at"])).toBe("FOR NO KEY UPDATE");
    // Updating column covered by non-partial UNIQUE(tenant_id, id, currency) -> FOR UPDATE!
    expect(deriveLockStrength(accounts, "update", ["currency"])).toBe("FOR UPDATE");
    expect(deriveLockStrength(accounts, "update", ["code"])).toBe("FOR UPDATE");
  });

  it("enforces Graph.lockOrder DAG, counter anchor ordering, and appendOnly lock ban", () => {
    // Rejects lockOrder inversion when strictDeclaredOrder: true
    expectInvariantCode(
      () =>
        planLockOrder(
          testGraph,
          [
            { kind: "scopeLock", table: "polities", where: { code: "NORTH" } },
            { kind: "scopeLock", table: "envoys", where: { id: ID_A } },
          ],
          { strictDeclaredOrder: true },
        ),
      "PGCANON_LOCK_ORDER_INVERSION",
    );

    // Automatically reorders hoisted locks in atomic() (strictDeclaredOrder: false)
    const hoisted = planLockOrder(testGraph, [
      { kind: "scopeLock", table: "polities", where: { code: "NORTH" } },
      { kind: "scopeLock", table: "envoys", where: { id: ID_A } },
      { kind: "advisoryLock", key: "z-key" },
      { kind: "advisoryLock", key: "a-key" },
    ]);
    expect(hoisted.map((l) => (l.kind === "advisoryLock" ? l.key : l.table))).toEqual([
      "a-key",
      "z-key",
      "envoys",
      "polities",
    ]);

    // Rejects counter sourceTable locked before anchorTable
    expectInvariantCode(
      () =>
        planLockOrder(
          testGraph,
          [
            { kind: "scopeLock", table: "tenant_members", where: { user_id: USER_ID } },
            { kind: "scopeLock", table: "tenants", where: { id: TENANT_ID } },
          ],
          { strictDeclaredOrder: true },
        ),
      "PGCANON_ANCHOR_LOCK_ORDER",
    );

    // Rejects row lock on appendOnly table
    expectInvariantCode(
      () =>
        planLockOrder(testGraph, [
          { kind: "scopeLock", table: "ledger_entries", where: { id: ID_A } },
        ]),
      "PGCANON_APPEND_ONLY_LOCK",
    );
  });

  it("compiles lockPeers with native UUID ordering (zero COLLATE C on uuid) and text-only COLLATE C + composite unnest", () => {
    const scope = asTenant(TENANT_ID, USER_ID);
    const runtime = { tenantId: TENANT_ID, userId: USER_ID };

    // UUID PKs: native order, zero COLLATE "C" on uuid!
    const uuidPeers = compileLockStatement(
      testGraph,
      {
        kind: "lockPeers",
        table: "ledger_accounts",
        keys: [{ id: ID_B }, { id: ID_A }, { id: ID_B }],
        strength: "FOR SHARE",
        selectColumns: ["id", "currency"],
      },
      scope,
      runtime,
      "w3.test",
    );
    expect(uuidPeers.sql).not.toContain('COLLATE "C"');
    expect(uuidPeers.sql).toContain("ORDER BY t.tenant_id ASC, t.id ASC");
    expect(uuidPeers.sql).toContain("FOR SHARE");
    expect(uuidPeers.params).toEqual([TENANT_ID, [ID_A, ID_B]]);

    // Composite natural PK (text + integer): unnest join + COLLATE "C" ONLY on text column!
    const compositePeers = compileLockStatement(
      testGraph,
      {
        kind: "lockPeers",
        table: "tile_dirty_outbox",
        keys: [
          { region_key: "r2", slot: 2 },
          { region_key: "r1", slot: 1 },
        ],
        strength: "FOR NO KEY UPDATE",
      },
      scope,
      runtime,
      "world.dirty",
    );
    expect(compositePeers.sql).toContain(
      "INNER JOIN unnest($1::text[], $2::integer[]) AS __peers(k0, k1)",
    );
    expect(compositePeers.sql).toContain('ORDER BY t.region_key COLLATE "C" ASC, t.slot ASC');
  });

  it("enforces appendOnly mutation bans, sink RETURNING bans, and counter/revColumn write bans", () => {
    const scope = asTenant(TENANT_ID, USER_ID);
    const runtime = { tenantId: TENANT_ID, userId: USER_ID };

    expectInvariantCode(
      () =>
        compileEffect(
          testGraph,
          {
            kind: "update",
            table: "ledger_entries",
            set: { amount_minor: 100n },
            where: { id: ID_A },
          },
          scope,
          runtime,
          "bad.update",
        ),
      "PGCANON_APPEND_ONLY_MUTATION",
    );

    expectInvariantCode(
      () =>
        compileEffect(
          testGraph,
          { kind: "delete", table: "ledger_entries", where: { id: ID_A } },
          scope,
          runtime,
          "bad.delete",
        ),
      "PGCANON_APPEND_ONLY_MUTATION",
    );

    expectInvariantCode(
      () =>
        compileEffect(
          testGraph,
          {
            kind: "insert",
            table: "outbox_messages",
            values: { topic: "x", payload_json: { a: 1 } },
            returning: ["id"],
          },
          scope,
          runtime,
          "bad.sink",
        ),
      "PGCANON_SINK_RETURNING",
    );

    expectInvariantCode(
      () =>
        compileEffect(
          testGraph,
          {
            kind: "update",
            table: "tenants",
            set: { owner_count: 99 },
            where: { id: TENANT_ID },
          },
          scope,
          runtime,
          "bad.counter",
        ),
      "PGCANON_COUNTER_COLUMN_WRITE",
    );

    expectInvariantCode(
      () =>
        compileEffect(
          testGraph,
          {
            kind: "update",
            table: "tile_dirty_outbox",
            set: { dirty_rev: 5n },
            where: { region_key: "r1", slot: 1 },
          },
          asSystem("worker", TENANT_ID, "sync"),
          runtime,
          "bad.rev",
        ),
      "PGCANON_COUNTER_COLUMN_WRITE",
    );
  });

  it("compiles runtime undefined-omit vs null-clear, empty patches, RETURNING OLD/NEW, unnest insertMany, and 3-step/merge reconcileChildren", () => {
    const scope = asTenant(TENANT_ID, USER_ID);
    const runtime = { tenantId: TENANT_ID, userId: USER_ID };

    // Empty patch emits zero SQL statements
    const empty = compileEffect(
      testGraph,
      {
        kind: "update",
        table: "proposals",
        set: { title: undefined, notes: undefined },
        where: { id: ID_A },
      },
      scope,
      runtime,
      "patch.empty",
    );
    expect(empty).toEqual([]);

    // undefined omitted, explicit null preserved, PG 18 RETURNING OLD/NEW + OCC version check
    const patch = compileEffect(
      testGraph,
      {
        kind: "update",
        table: "proposals",
        set: { title: undefined, notes: null, version: 2 },
        setExprs: { updated_at: expr.now() },
        where: { id: ID_A },
        expectedVersion: { column: "version", value: 1 },
        returningOldNew: ["notes", "version"],
      },
      scope,
      runtime,
      "patch.clear",
    );
    expect(patch).toHaveLength(1);
    expect(patch[0]?.sql).not.toContain("title =");
    expect(patch[0]?.sql).toContain("notes = $1::text");
    expect(patch[0]?.sql).toContain("updated_at = pg_catalog.now()");
    expect(patch[0]?.sql).toContain("AND version = $5::int");
    expect(patch[0]?.sql).toContain('OLD.notes AS "old_notes"');
    expect(patch[0]?.sql).toContain('NEW.notes AS "new_notes"');
    expect(patch[0]?.params[0]).toBeNull();

    // insertMany via unnest
    const bulk = compileEffect(
      testGraph,
      {
        kind: "insertMany",
        table: "ledger_entries",
        columns: ["account_id", "amount_minor", "currency"],
        rows: [
          { account_id: ID_A, amount_minor: 500n, currency: "USD" },
          { account_id: ID_B, amount_minor: -500n, currency: "USD" },
        ],
      },
      scope,
      runtime,
      "bulk.entries",
    );
    expect(bulk).toHaveLength(1);
    expect(bulk[0]?.sql).toContain("FROM unnest($2::uuid[], $3::bigint[], $4::text[])");
    expect(bulk[0]?.params).toEqual([TENANT_ID, [ID_A, ID_B], ["500", "-500"], ["USD", "USD"]]);

    // reconcileChildren: three-step + deferConstraint
    const threeStep = compileEffect(
      testGraph,
      {
        kind: "reconcileChildren",
        table: "proposal_lines",
        parentKey: { proposal_id: ID_A },
        idColumn: "id",
        columns: ["position", "description", "line_total_minor"],
        rows: [
          { id: ID_B, values: { position: 1, description: "Kept", line_total_minor: 100n } },
          { id: null, values: { position: 2, description: "New", line_total_minor: 200n } },
        ],
        mode: "three-step",
        deferConstraint: "proposal_lines_position_unique",
      },
      scope,
      runtime,
      "reconcile.3step",
    );
    expect(threeStep.map((q) => q.label)).toEqual([
      "reconcile.3step.defer.proposal_lines_position_unique",
      "reconcile.3step.reconcile_3step.delete.proposal_lines",
      "reconcile.3step.reconcile_3step.update.proposal_lines",
      "reconcile.3step.reconcile_3step.insert.proposal_lines",
      "reconcile.3step.immediate.proposal_lines_position_unique",
    ]);

    // reconcileChildren: PG 18 MERGE ... WHEN NOT MATCHED BY SOURCE
    const merged = compileEffect(
      testGraph,
      {
        kind: "reconcileChildren",
        table: "proposal_lines",
        parentKey: { proposal_id: ID_A },
        idColumn: "id",
        columns: ["position", "description", "line_total_minor"],
        rows: [{ id: null, values: { position: 1, description: "New", line_total_minor: 200n } }],
        mode: "merge",
        deferConstraint: "proposal_lines_position_unique",
      },
      scope,
      runtime,
      "reconcile.merge",
    );
    expect(merged).toHaveLength(3);
    expect(merged[1]?.sql).toContain("MERGE INTO public.proposal_lines AS target");
    expect(merged[1]?.sql).toContain(
      "WHEN NOT MATCHED BY SOURCE AND target.tenant_id = $1::uuid AND target.proposal_id = $2::uuid THEN DELETE",
    );
  });

  it("enforces fail-closed CTE assertions (sibling RAW, unconsumed lock CTE, sink RETURNING, appendOnly)", () => {
    expectInvariantCode(
      () =>
        compileCteStatement(
          testGraph,
          "bad.raw",
          [
            {
              name: "w",
              writesTable: "proposals",
              readsTables: [],
              sql: "UPDATE public.proposals SET title = 'x'",
            },
            {
              name: "r",
              readsTables: ["proposals"],
              sql: "SELECT id FROM public.proposals",
            },
          ],
          "SELECT id FROM r",
        ),
      "PGCANON_SIBLING_CTE_RAW",
    );

    expectInvariantCode(
      () =>
        compileCteStatement(
          testGraph,
          "bad.unconsumed",
          [
            {
              name: "locked_p",
              locksTable: "proposals",
              readsTables: [],
              sql: "SELECT id FROM public.proposals FOR NO KEY UPDATE",
            },
          ],
          "SELECT 1",
        ),
      "PGCANON_UNCONSUMED_LOCK_CTE",
    );

    expectInvariantCode(
      () =>
        compileCteStatement(
          testGraph,
          "bad.sink_ret",
          [
            {
              name: "ins_outbox",
              writesTable: "outbox_messages",
              readsTables: [],
              hasReturning: true,
              sql: "INSERT INTO public.outbox_messages (tenant_id, topic, payload_json) VALUES ($1::uuid, 't', '{}'::jsonb) RETURNING id",
            },
          ],
          "SELECT id FROM ins_outbox",
        ),
      "PGCANON_SINK_RETURNING",
    );

    expectInvariantCode(
      () =>
        compileCteStatement(
          testGraph,
          "bad.append_cte",
          [
            {
              name: "del_entry",
              writesTable: "ledger_entries",
              readsTables: [],
              sql: "DELETE FROM public.ledger_entries",
            },
          ],
          "SELECT 1",
        ),
      "PGCANON_APPEND_ONLY_MUTATION",
    );
  });

  it("verifies onConstraint against Graph, definerTransition metadata, and outputShape wire round-trip", () => {
    expectInvariantCode(
      () =>
        sqlTransition(testGraph, {
          name: "bad.constraint",
          scopes: ["tenant"],
          touchesTables: ["tenants"],
          output: outputShape({ id: codecs.uuid }),
          onConstraint: { typo_nonexistent_constraint: "Oops" },
          execute: async () => ({ kind: "rejected", reason: { kind: "NotFound" } }),
        }),
      "PGCANON_UNKNOWN_CONSTRAINT",
    );

    expectInvariantCode(
      () =>
        definerTransition(testGraph, {
          name: "bad.undeclared",
          scopes: ["user"],
          touchesTables: ["tenants"],
          output: outputShape({ id: codecs.uuid }),
          functionName: "app.does_not_exist",
          argTypes: ["text"],
          args: () => ["x"],
          selectColumns: [{ sqlExpr: "id::text", alias: "id" }],
        }),
      "PGCANON_UNDECLARED_DEFINER_FN",
    );

    expectInvariantCode(
      () =>
        definerTransition(testGraph, {
          name: "bad.not_definer",
          scopes: ["user"],
          touchesTables: ["tenants"],
          output: outputShape({ id: codecs.uuid }),
          functionName: "app.not_definer_helper",
          argTypes: ["text"],
          args: () => ["x"],
          selectColumns: [{ sqlExpr: "id::text", alias: "id" }],
        }),
      "PGCANON_NOT_SECURITY_DEFINER",
    );

    // Lossless outputShape toWire / fromWire with bigint + nullableField
    const shape = outputShape({
      id: codecs.uuid,
      total: codecs.bigint,
      note: nullableField(codecs.text),
      at: codecs.timestamptz,
    });
    const value = {
      id: ID_A,
      total: 9007199254740993123n,
      note: null,
      at: "2026-01-01T00:00:00.000000Z" as never,
    };
    const wire = shape.toWire(value);
    expect(wire["total"]).toBe("9007199254740993123");
    expect(wire["note"]).toBeNull();
    expect(shape.fromWire(wire)).toEqual(value);
  });
});

type FakeQueryResult = {
  readonly rows: readonly Record<string, unknown>[];
  readonly rowCount: number;
  readonly command?: string;
};

/** PostgreSQL-like command tag inference for the in-memory fake driver. */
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
  ) => Promise<FakeQueryResult>,
): {
  readonly driver: PgDriver;
  readonly queries: string[];
  readonly calls: { readonly sql: string; readonly params: readonly unknown[] | undefined }[];
  readonly destroyed: boolean[];
} {
  const queries: string[] = [];
  const calls: { readonly sql: string; readonly params: readonly unknown[] | undefined }[] = [];
  const destroyed: boolean[] = [];
  let connCount = 0;

  const run = async (sql: string, params: readonly unknown[] | undefined, attempt: number) => {
    queries.push(sql);
    calls.push({ sql, params });
    const res = await handler(sql, params, attempt);
    return { command: inferCommandTag(sql), ...res };
  };

  const driver: PgDriver = {
    async query<TRow>(sql: string, params?: readonly unknown[]) {
      const res = await run(sql, params, connCount);
      return res as unknown as { readonly rows: readonly TRow[]; readonly rowCount: number };
    },
    async connect(): Promise<PgLeasedConnection> {
      const myAttempt = connCount;
      connCount += 1;
      return {
        async query<TRow>(sql: string, params?: readonly unknown[]) {
          const res = await run(sql, params, myAttempt);
          return res as unknown as { readonly rows: readonly TRow[]; readonly rowCount: number };
        },
        release(destroy?: boolean) {
          destroyed.push(destroy === true);
        },
      };
    },
    async close() {},
  };
  return { driver, queries, calls, destroyed };
}

describe("Iteration 3: executor lifecycle, retries, preview & CommitUnknown (fake PgDriver)", () => {
  it("rejects async decide() in lockedTransition and missing counter anchor lock", async () => {
    const { driver } = makeFakeDriver(async (sql) => {
      if (sql.includes("app.enter_tenant_user")) {
        return {
          rows: [{ actor_role: "owner", now_utc: "2026-01-01T00:00:00.000000Z" }],
          rowCount: 1,
        };
      }
      return { rows: [{ id: ID_A }], rowCount: 1 };
    });

    const asyncDecideTr = lockedTransition(testGraph, {
      name: "bad.async_decide",
      scopes: ["tenant"],
      touchesTables: ["proposals"],
      output: outputShape({ id: codecs.uuid }),
      locks: () => [{ kind: "scopeLock", table: "proposals", where: { id: ID_A } }],
      loadState: async () => ({ id: ID_A }),
      // Intentionally return a Promise to prove runtime sync guard fails closed!
      decide: (async () => ({
        kind: "notFound",
      })) as unknown as () => { readonly kind: "notFound" },
    });

    await expectAsyncInvariantCode(
      () => apply(driver, asyncDecideTr, asTenant(TENANT_ID, USER_ID), {}),
      "PGCANON_ASYNC_DECIDE",
    );

    const missingAnchorTr = sqlTransition(testGraph, {
      name: "bad.missing_anchor",
      scopes: ["tenant"],
      touchesTables: ["tenant_members"],
      output: outputShape({ id: codecs.uuid }),
      locks: () => [],
      execute: async () => ({ kind: "rejected", reason: { kind: "NotFound" } }),
    });

    await expectAsyncInvariantCode(
      () => apply(driver, missingAnchorTr, asTenant(TENANT_ID, USER_ID), {}),
      "PGCANON_MISSING_ANCHOR_LOCK",
    );
  });

  it("distinguishes pre-commit socket drop (auto-retry) from post-commit socket drop (CommitUnknown)", async () => {
    const simpleTr = sqlTransition(testGraph, {
      name: "test.simple",
      scopes: ["user"],
      touchesTables: ["tenants"],
      output: outputShape({ ok: codecs.boolean }),
      execute: async () => ({ kind: "applied", value: { ok: true } }),
    });

    // 1. Pre-commit socket drop on attempt 0 -> destroys broken conn & retries cleanly on attempt 1!
    const preDrop = makeFakeDriver(async (sql, _params, attempt) => {
      if (sql.includes("app.enter_user") && attempt === 0) {
        throw new Error("Connection terminated unexpectedly");
      }
      if (sql.includes("app.enter_user")) {
        return {
          rows: [{ user_id: USER_ID, now_utc: "2026-01-01T00:00:00.000000Z" }],
          rowCount: 1,
        };
      }
      return { rows: [], rowCount: 0 };
    });
    const preRes = await apply(preDrop.driver, simpleTr, asUser(USER_ID), {}, { maxRetries: 1 });
    expect(preRes.status).toBe("applied");
    expect(preDrop.destroyed).toEqual([true, false]);

    // 2. Post-commit socket drop (non-idempotent) -> NEVER retries, returns CommitUnknown!
    const postDrop = makeFakeDriver(async (sql) => {
      if (sql.includes("app.enter_user")) {
        return {
          rows: [{ user_id: USER_ID, now_utc: "2026-01-01T00:00:00.000000Z" }],
          rowCount: 1,
        };
      }
      if (sql === "COMMIT") {
        throw new Error("Connection terminated unexpectedly");
      }
      return { rows: [], rowCount: 0 };
    });
    const postRes = await apply(postDrop.driver, simpleTr, asUser(USER_ID), {}, { maxRetries: 2 });
    expect(postRes.status).toBe("rejected");
    if (postRes.status === "rejected") {
      expect(postRes.reason).toEqual({ kind: "CommitUnknown" });
    }
    expect(postDrop.destroyed).toEqual([true]);
  });

  it("handles 40P01/40001 retries, 25P04 fatal timeout (destroy without ROLLBACK), and preview pg_try_advisory_xact_lock", async () => {
    const tr = sqlTransition(testGraph, {
      name: "test.retry_and_preview",
      scopes: ["tenant"],
      touchesTables: ["proposals"],
      output: outputShape({ ok: codecs.boolean }),
      idempotency: () => ({ key: "k1", canonicalInput: { a: 1 } }),
      execute: async () => ({ kind: "applied", value: { ok: true } }),
    });

    // 1. 40P01 on attempt 0 -> retried cleanly on attempt 1
    const deadlockMock = makeFakeDriver(async (sql, _params, attempt) => {
      if (sql.includes("app.enter_tenant_user")) {
        return {
          rows: [{ actor_role: "owner", now_utc: "2026-01-01T00:00:00.000000Z" }],
          rowCount: 1,
        };
      }
      if (sql.includes("pg_advisory_xact_lock")) {
        return { rows: [], rowCount: 0 };
      }
      if (sql.includes("command_receipts") && sql.includes("SELECT")) {
        if (attempt === 0) {
          throw Object.assign(new Error("deadlock detected"), { code: "40P01" });
        }
        return { rows: [], rowCount: 0 };
      }
      if (sql.includes("INSERT INTO public.command_receipts")) {
        return { rows: [{ id: ID_A }], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    });
    const retryRes = await apply(
      deadlockMock.driver,
      tr,
      asTenant(TENANT_ID, USER_ID),
      {},
      { maxRetries: 1 },
    );
    expect(retryRes.status).toBe("applied");

    // 2. 25P04 fatal transaction_timeout -> destroys connection without issuing ROLLBACK!
    const fatalMock = makeFakeDriver(async (sql) => {
      if (sql.includes("app.enter_tenant_user")) {
        throw Object.assign(new Error("terminating connection due to transaction timeout"), {
          code: "25P04",
        });
      }
      return { rows: [], rowCount: 0 };
    });
    const fatalRes = await apply(
      fatalMock.driver,
      tr,
      asTenant(TENANT_ID, USER_ID),
      {},
      { maxRetries: 0 },
    );
    expect(fatalRes.status).toBe("rejected");
    if (fatalRes.status === "rejected") {
      expect(fatalRes.reason).toEqual({ kind: "TimedOut", code: "25P04" });
    }
    expect(fatalMock.queries).not.toContain("ROLLBACK");
    expect(fatalMock.destroyed).toEqual([true]);

    // 3. preview() uses pg_try_advisory_xact_lock (non-blocking) + SET CONSTRAINTS ALL IMMEDIATE + ROLLBACK!
    const previewMock = makeFakeDriver(async (sql) => {
      if (sql.includes("app.enter_tenant_user")) {
        return {
          rows: [{ actor_role: "owner", now_utc: "2026-01-01T00:00:00.000000Z" }],
          rowCount: 1,
        };
      }
      if (sql.includes("pg_try_advisory_xact_lock")) {
        return { rows: [{ acquired: "true" }], rowCount: 1 };
      }
      if (sql.includes("command_receipts")) {
        return { rows: [], rowCount: 0 };
      }
      return { rows: [], rowCount: 0 };
    });
    const prevRes = await preview(previewMock.driver, tr, asTenant(TENANT_ID, USER_ID), {});
    expect(prevRes.status).toBe("previewed");
    const _mustNotBeApplied: Exclude<typeof prevRes.status, "previewed" | "replayed" | "rejected"> =
      undefined as never;
    void _mustNotBeApplied;
    expect(previewMock.queries.some((q) => q.includes("pg_try_advisory_xact_lock"))).toBe(true);
    expect(previewMock.queries).toContain("SET CONSTRAINTS ALL IMMEDIATE");
    expect(previewMock.queries).toContain("ROLLBACK");
    expect(previewMock.queries).not.toContain("COMMIT");

    // 4. preview() when pg_try_advisory_xact_lock returns false -> immediate Contended(55P03)
    const contendedPreviewMock = makeFakeDriver(async (sql) => {
      if (sql.includes("app.enter_tenant_user")) {
        return {
          rows: [{ actor_role: "owner", now_utc: "2026-01-01T00:00:00.000000Z" }],
          rowCount: 1,
        };
      }
      if (sql.includes("pg_try_advisory_xact_lock")) {
        return { rows: [{ acquired: "false" }], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    });
    const contRes = await preview(
      contendedPreviewMock.driver,
      tr,
      asTenant(TENANT_ID, USER_ID),
      {},
    );
    expect(contRes.status).toBe("rejected");
    if (contRes.status === "rejected") {
      expect(contRes.reason).toEqual({ kind: "Contended", code: "55P03" });
    }

    // 5. PGC* SQLSTATE (security breach) throws PgCanonInvariantError instead of returning rejected!
    const pgcMock = makeFakeDriver(async (sql) => {
      if (sql.includes("app.enter_tenant_user")) {
        throw Object.assign(new Error("scope tamper detected"), { code: "PGC01" });
      }
      return { rows: [], rowCount: 0 };
    });
    await expectAsyncInvariantCode(
      () => apply(pgcMock.driver, tr, asTenant(TENANT_ID, USER_ID), {}, { maxRetries: 2 }),
      "PGC01",
    );
  });
});

// ---------------------------------------------------------------------------
// Audit remediation (executors): D1, D2, D7, D8, D10, D12, D13, U2, U6, U7, L4, L10
// ---------------------------------------------------------------------------

const NOW = "2026-01-01T00:00:00.000000Z";
const AUDIT_ID = "01950000-0000-7000-8000-0000000000a1";

function tenantEntry(role: string): FakeQueryResult {
  return { rows: [{ now_utc: NOW, actor_role: role }], rowCount: 1 };
}

const EMPTY: FakeQueryResult = { rows: [], rowCount: 0 };

const okShape = outputShape({ ok: codecs.boolean });

describe("Audit remediation: requiredRoles intersection (D1) and system-scope audit entry (U6/U3)", () => {
  const ownerOnly = sqlTransition(testGraph, {
    name: "d1.owner_only",
    scopes: ["tenant"],
    requiredRoles: ["owner"],
    touchesTables: ["proposals"],
    output: okShape,
    execute: async () => ({ kind: "applied", value: { ok: true } }),
  });

  it("intersects caller requireRole(...) with transition.requiredRoles across apply, preview, can and canApply", async () => {
    // Middleware-style broad requireRole must NOT override the owner-only transition.
    const fake = makeFakeDriver(async (sql) =>
      sql.includes("app.enter_tenant_user") ? tenantEntry("member") : EMPTY,
    );
    const broad = asTenant(TENANT_ID, USER_ID).requireRole("owner", "member", "viewer");
    for (const verb of [apply, preview] as const) {
      const res = await verb(fake.driver, ownerOnly, broad, {});
      expect(res.status).toBe("rejected");
      if (res.status === "rejected") expect(res.reason).toEqual({ kind: "Forbidden" });
    }
    const entryCalls = fake.calls.filter((c) => c.sql.includes("app.enter_tenant_user"));
    expect(entryCalls).toHaveLength(2);
    for (const call of entryCalls) expect(call.params?.[2]).toEqual(["owner"]);
    expect(fake.queries).not.toContain("COMMIT");

    const canRes = await can(fake.driver, ownerOnly, broad, {});
    expect(canRes.status === "ok" && canRes.value).toEqual({
      allowed: false,
      reason: { kind: "Forbidden" },
    });
    const canApplyRes = await canApply(fake.driver, ownerOnly, broad, {});
    expect(canApplyRes.allowed).toBe(false);
    expect(canApplyRes.reasons).toEqual([{ kind: "Forbidden" }]);

    // Disjoint caller roles -> Forbidden with ZERO round-trips.
    const disjoint = makeFakeDriver(async () => EMPTY);
    const viewerOnly = asTenant(TENANT_ID, USER_ID).requireRole("viewer");
    const disjointRes = await apply(disjoint.driver, ownerOnly, viewerOnly, {});
    expect(disjointRes.status === "rejected" && disjointRes.reason).toEqual({ kind: "Forbidden" });
    expect(disjointRes.metrics).toEqual({ envelopeRoundTrips: 0, bodyRoundTrips: 0 });
    expect(disjoint.queries).toHaveLength(0);

    // Owner passes.
    const owner = makeFakeDriver(async (sql) =>
      sql.includes("app.enter_tenant_user") ? tenantEntry("owner") : EMPTY,
    );
    const ok = await apply(owner.driver, ownerOnly, broad, {});
    expect(ok.status).toBe("applied");

    // atomic() intersects all step requiredRoles into effectiveScope before enterScopeOnConn.
    const memberOrOwner = sqlTransition(testGraph, {
      name: "u6.member_or_owner",
      scopes: ["tenant"],
      requiredRoles: ["owner", "member"],
      touchesTables: ["proposals"],
      output: okShape,
      execute: async () => ({ kind: "applied", value: { ok: true } }),
    });
    const atomicFake = makeFakeDriver(async (sql) =>
      sql.includes("app.enter_tenant_user") ? tenantEntry("owner") : EMPTY,
    );
    const atomicOk = await atomic(atomicFake.driver, broad, [
      [memberOrOwner, {}],
      [ownerOnly, {}],
    ]);
    expect(atomicOk.status).toBe("applied");
    expect(
      atomicFake.calls.find((c) => c.sql.includes("app.enter_tenant_user"))?.params?.[2],
    ).toEqual(["owner"]);

    const atomicDisjoint = makeFakeDriver(async () => EMPTY);
    const memberOnly = sqlTransition(testGraph, {
      name: "u6.member_only",
      scopes: ["tenant"],
      requiredRoles: ["member"],
      touchesTables: ["proposals"],
      output: okShape,
      execute: async () => ({ kind: "applied", value: { ok: true } }),
    });
    const atomicDenied = await atomic(atomicDisjoint.driver, broad, [
      [memberOnly, {}],
      [ownerOnly, {}],
    ]);
    expect(atomicDenied.status === "rejected" && atomicDenied.reason).toEqual({
      kind: "Forbidden",
    });
    expect(atomicDenied.metrics).toEqual({ envelopeRoundTrips: 0, bodyRoundTrips: 0 });
    expect(atomicDisjoint.queries).toHaveLength(0);
  });

  const systemTr = sqlTransition(testGraph, {
    name: "u6.system_check",
    scopes: ["system"],
    touchesTables: ["proposals"],
    output: okShape,
    execute: async () => ({ kind: "applied", value: { ok: true } }),
    evaluateCan: async () => ({ allowed: true }),
  });
  const systemScope = asSystem("ops-bot", TENANT_ID, "incident-42");

  function twoStepHandler(failAttachOnAttempt?: number) {
    return async (sql: string, _p: readonly unknown[] | undefined, attempt: number) => {
      if (sql.includes("system_audit.probe")) {
        throw new Error("system_audit.probe must not be emitted");
      }
      if (sql.includes("app.issue_system_audit")) {
        return { rows: [{ audit_id: AUDIT_ID, proof: "secret-proof-hmac" }], rowCount: 1 };
      }
      if (sql.includes("app.attach_system_audit")) {
        if (attempt === failAttachOnAttempt) {
          throw Object.assign(new Error("could not serialize"), { code: "40001" });
        }
        return {
          rows: [{ now_utc: NOW, tenant_id: TENANT_ID, actor: "ops-bot", audit_id: AUDIT_ID }],
          rowCount: 1,
        };
      }
      return EMPTY;
    };
  }

  it("can()/canApply() under system scope: pre-BEGIN issue_system_audit + READ ONLY attach (no 25006)", async () => {
    const fake = makeFakeDriver(twoStepHandler());
    const res = await can(fake.driver, systemTr, systemScope, {});
    expect(res.status === "ok" && res.value).toEqual({ allowed: true });
    const issueIdx = fake.queries.findIndex((q) => q.includes("FROM app.issue_system_audit("));
    const beginIdx = fake.queries.findIndex((q) => q.includes("BEGIN"));
    const attachIdx = fake.queries.findIndex((q) => q.includes("FROM app.attach_system_audit("));
    expect(issueIdx).toBeGreaterThanOrEqual(0);
    expect(issueIdx).toBeLessThan(beginIdx);
    expect(fake.queries[beginIdx]).toContain("READ COMMITTED READ ONLY");
    expect(attachIdx).toBeGreaterThan(beginIdx);
    const attachCall = fake.calls[attachIdx];
    expect(attachCall?.params).toEqual([TENANT_ID, "ops-bot", AUDIT_ID, "secret-proof-hmac"]);

    const canApplyRes = await canApply(fake.driver, systemTr, systemScope, {});
    expect(canApplyRes.allowed).toBe(true);
  });

  it("apply() under system scope issues ONE committed audit ticket reused across retries and redacts the proof in traces", async () => {
    const fake = makeFakeDriver(twoStepHandler(0));
    const traces: SqlTraceEvent[] = [];
    const res = await apply(
      fake.driver,
      systemTr,
      systemScope,
      {},
      {
        maxRetries: 1,
        onTrace: (e) => traces.push(e),
      },
    );
    expect(res.status).toBe("applied");
    expect(fake.queries.filter((q) => q.includes("FROM app.issue_system_audit("))).toHaveLength(1);
    expect(fake.queries.filter((q) => q.includes("FROM app.attach_system_audit("))).toHaveLength(2);
    const attachTraces = traces.filter((t) => t.label.endsWith(".attach_system_audit"));
    expect(attachTraces.length).toBeGreaterThan(0);
    for (const t of attachTraces) expect(t.redactedParams[3]).toBe("[REDACTED]");
    expect(JSON.stringify(traces)).not.toContain("secret-proof-hmac");
    expect(traces.some((t) => t.label.endsWith(".issue_system_audit"))).toBe(true);
  });

  it("enterScopeOnConn rejects tenant-scoped system entry without a pre-committed audit ticket", async () => {
    const fake = makeFakeDriver(async () => EMPTY);
    const { enterScopeOnConn } = await import("../src/index.js");
    const conn = await fake.driver.connect();
    try {
      await expect(enterScopeOnConn(conn, systemScope, "op.no_ticket")).rejects.toSatisfy(
        (e: unknown) => isPgCanonInvariantError(e) && e.code === "PGCANON_SYSTEM_AUDIT_MISSING",
      );
      expect(fake.queries).toHaveLength(0);
    } finally {
      conn.release();
    }
  });

  it("emits onTrace events for worker, guest and actor scope entries", async () => {
    const fake = makeFakeDriver(async (sql) => {
      if (
        sql.includes("enter_worker") ||
        sql.includes("enter_guest") ||
        sql.includes("enter_actor")
      ) {
        return { rows: [{ now_utc: NOW }], rowCount: 1 };
      }
      return EMPTY;
    });
    const { asActor, asGuest, enterScopeOnConn } = await import("../src/index.js");
    const traces: SqlTraceEvent[] = [];
    const conn = await fake.driver.connect();
    try {
      await enterScopeOnConn(conn, asWorker("bg-job"), "op.worker", (e) => traces.push(e));
      await enterScopeOnConn(conn, asGuest(), "op.guest", (e) => traces.push(e));
      await enterScopeOnConn(conn, asActor(USER_ID), "op.actor", (e) => traces.push(e));
    } finally {
      conn.release();
    }
    expect(traces.map((t) => t.label)).toEqual([
      "op.worker.enter_worker",
      "op.guest.enter_guest",
      "op.actor.enter_actor",
    ]);
  });
});

describe("Audit remediation: connection poisoning, COMMIT tag, connection-loss classification, commitLsn (U2, U7, D10, D12)", () => {
  const simple = sqlTransition(testGraph, {
    name: "u7.simple",
    scopes: ["tenant"],
    touchesTables: ["proposals"],
    output: okShape,
    execute: async () => ({ kind: "applied", value: { ok: true } }),
  });
  const scope = asTenant(TENANT_ID, USER_ID);

  it("PGCxx security breaches destroy the connection (never released back with an aborted tx)", async () => {
    const pgc = makeFakeDriver(async (sql) => {
      if (sql.includes("app.enter_tenant_user")) {
        throw Object.assign(new Error("tenant already entered"), { code: "PGC01" });
      }
      return EMPTY;
    });
    await expectAsyncInvariantCode(() => apply(pgc.driver, simple, scope, {}), "PGC01");
    expect(pgc.destroyed).toEqual([true]);
    expect(pgc.queries).not.toContain("ROLLBACK");

    await expectAsyncInvariantCode(() => can(pgc.driver, simple, scope, {}), "PGC01");
    expect(pgc.destroyed).toEqual([true, true]);

    expect(isSecurityBreachError(Object.assign(new Error("x"), { code: "PGC01" }))).toBe(true);
    expect(isSecurityBreachError(Object.assign(new Error("x"), { code: "40001" }))).toBe(false);
  });

  it("COMMIT answered with tag ROLLBACK fails closed (PGCANON_UNEXPECTED_COMMIT_TAG)", async () => {
    const fake = makeFakeDriver(async (sql) => {
      if (sql.includes("app.enter_tenant_user")) return tenantEntry("owner");
      if (sql === "COMMIT") return { rows: [], rowCount: 0, command: "ROLLBACK" };
      return EMPTY;
    });
    await expectAsyncInvariantCode(
      () => apply(fake.driver, simple, scope, {}),
      "PGCANON_UNEXPECTED_COMMIT_TAG",
    );
    await expectAsyncInvariantCode(
      () => atomic(fake.driver, scope, [[simple as never, {}]]),
      "PGCANON_UNEXPECTED_COMMIT_TAG",
    );
    await expectAsyncInvariantCode(
      () => unsafeSql(fake.driver, scope, "SELECT 1::text", [], codecs.text),
      "PGCANON_UNEXPECTED_COMMIT_TAG",
    );
  });

  it.each<readonly [string, () => FakeQueryResult]>([
    [
      "a client read timeout",
      () => {
        throw new Error("Query read timeout");
      },
    ],
    [
      "40003 statement_completion_unknown",
      () => {
        throw Object.assign(new Error("statement completion unknown"), { code: "40003" });
      },
    ],
    [
      "a PANIC (failed WAL flush)",
      () => {
        throw Object.assign(new Error("could not fsync file"), {
          code: "58030",
          severity: "PANIC",
          length: 100,
        });
      },
    ],
    [
      "a PANIC whose severity the server translated",
      () => {
        throw Object.assign(new Error("konnte Datei nicht fsyncen"), {
          code: "58030",
          severity: "PANIK",
          length: 100,
        });
      },
    ],
    [
      "a PANIC inside a wrapper that copied only its SQLSTATE",
      () => {
        const panic = Object.assign(new Error("could not fsync file"), {
          code: "58030",
          severity: "PANIC",
          length: 100,
        });
        throw Object.assign(new Error("db error", { cause: panic }), { code: "58030" });
      },
    ],
    [
      "a reply with no command tag",
      // Overrides the fake's inferred tag with none, as a driver that omits it would.
      () => ({ rows: [], rowCount: 0, command: undefined }) as unknown as FakeQueryResult,
    ],
  ])(
    "a COMMIT that ends in %s is CommitUnknown, sends no ROLLBACK and destroys the connection",
    async (_, onCommit) => {
      const run = async (call: (driver: PgDriver) => Promise<unknown>) => {
        const fake = makeFakeDriver(async (sql) => {
          if (sql.includes("app.enter_tenant_user")) return tenantEntry("owner");
          if (sql === "COMMIT") return onCommit();
          return EMPTY;
        });
        const res = await call(fake.driver);
        return { res, queries: fake.queries, destroyed: fake.destroyed };
      };
      const outcomes = [
        await run((d) => apply(d, simple, scope, {}, { maxRetries: 2 })),
        await run((d) => atomic(d, scope, [[simple as never, {}]], { maxRetries: 2 })),
        await run((d) => unsafeSql(d, scope, "SELECT 1::text", [], codecs.text)),
      ];
      for (const { res, queries, destroyed } of outcomes) {
        expect(res).toMatchObject({ status: "rejected", reason: { kind: "CommitUnknown" } });
        expect(queries.filter((q) => q === "COMMIT")).toHaveLength(1);
        expect(queries).not.toContain("ROLLBACK");
        expect(destroyed).toEqual([true]);
      }
    },
  );

  it("a statement failure swallowed inside execute() poisons the context and can never report applied", async () => {
    const swallowing = sqlTransition(testGraph, {
      name: "u7.swallow",
      scopes: ["tenant"],
      touchesTables: ["tenants"],
      output: okShape,
      onConstraint: { tenants_last_owner: "LastOwner" },
      execute: async ({ runEffect }) => {
        try {
          await runEffect({
            kind: "update",
            table: "tenants",
            set: { name: "x" },
            where: { id: TENANT_ID },
          });
        } catch {
          // Author bug: swallow the failure and claim success.
        }
        return { kind: "applied", value: { ok: true } };
      },
    });
    const fake = makeFakeDriver(async (sql) => {
      if (sql.includes("app.enter_tenant_user")) return tenantEntry("owner");
      if (sql.includes("UPDATE public.tenants")) {
        throw Object.assign(new Error("check violation"), {
          code: "23514",
          constraint: "tenants_last_owner",
        });
      }
      return EMPTY;
    });
    const res = await apply(fake.driver, swallowing, scope, {});
    expect(res.status).toBe("rejected");
    if (res.status === "rejected") {
      expect(res.reason).toEqual({
        kind: "ConstraintViolation",
        code: "LastOwner",
        constraint: "tenants_last_owner",
      });
    }
    expect(fake.queries).not.toContain("COMMIT");
    expect(fake.queries).toContain("ROLLBACK");
  });

  it("classifies EPIPE/ECONNRESET as connection loss (never a SQLSTATE): CommitUnknown after COMMIT, ConnectionLost before", async () => {
    const epipe = Object.assign(new Error("write EPIPE"), {
      code: "EPIPE",
      errno: -32,
      syscall: "write",
    });
    expect(isPgDatabaseError(epipe)).toBe(false);
    expect(isPgDatabaseError(Object.assign(new Error("bare"), { code: "EPIPE" }))).toBe(false);
    expect(isPgDatabaseError(Object.assign(new Error("bare"), { code: "EINTR" }))).toBe(false);
    expect(isPgDatabaseError(Object.assign(new Error("bare"), { code: "ELOOP" }))).toBe(false);
    expect(isPgDatabaseError(Object.assign(new Error("bare"), { code: "E2BIG" }))).toBe(false);
    expect(isPgDatabaseError(Object.assign(new Error("ser"), { code: "40001" }))).toBe(true);
    expect(isPgDatabaseError(Object.assign(new Error("lower"), { code: "abcde" }))).toBe(false);
    expect(isConnectionLossError(epipe)).toBe(true);
    expect(isConnectionLossError(Object.assign(new Error("reset"), { code: "ECONNRESET" }))).toBe(
      true,
    );
    expect(isConnectionLossError(new Error("invalid socket option in user parser"))).toBe(false);
    for (const code of ["57P01", "57P02", "57P03", "57P05"]) {
      expect(isConnectionLossError(Object.assign(new Error("ended"), { code }))).toBe(true);
    }

    const postCommit = makeFakeDriver(async (sql) => {
      if (sql.includes("app.enter_tenant_user")) return tenantEntry("owner");
      if (sql === "COMMIT") throw epipe;
      return EMPTY;
    });
    const post = await apply(postCommit.driver, simple, scope, {}, { maxRetries: 2 });
    expect(post.status === "rejected" && post.reason).toEqual({ kind: "CommitUnknown" });
    expect(postCommit.destroyed).toEqual([true]);

    const preCommit = makeFakeDriver(async (sql) => {
      if (sql.includes("app.enter_tenant_user")) throw epipe;
      return EMPTY;
    });
    const pre = await apply(preCommit.driver, simple, scope, {}, { maxRetries: 1 });
    expect(pre.status === "rejected" && pre.reason).toEqual({ kind: "ConnectionLost" });
    expect(preCommit.destroyed).toEqual([true, true]);
  });

  it("reads commitLsn AFTER COMMIT on the same connection", async () => {
    const fake = makeFakeDriver(async (sql) => {
      if (sql.includes("app.enter_tenant_user")) return tenantEntry("owner");
      if (sql.includes("pg_current_wal_lsn")) return { rows: [{ lsn: "0/16B3740" }], rowCount: 1 };
      return EMPTY;
    });
    const res = await apply(fake.driver, simple, scope, {}, { includeCommitLsn: true });
    expect(res.status === "applied" && res.commitLsn).toBe("0/16B3740");
    const commitIdx = fake.queries.indexOf("COMMIT");
    const lsnIdx = fake.queries.findIndex((q) => q.includes("pg_current_wal_lsn"));
    expect(commitIdx).toBeGreaterThanOrEqual(0);
    expect(lsnIdx).toBeGreaterThan(commitIdx);
  });
});

describe("Audit remediation: canonical JSON (D8) and Standard Schema (L10)", () => {
  it("rejects non-plain objects, the reserved bigint tag key, and sorts keys by code point", () => {
    for (const bad of [
      { at: new Date(0) },
      { m: new Map([["a", 1]]) },
      { s: new Set([1]) },
      { r: /x/ },
      {
        c: new (class Point {
          readonly x = 1;
        })(),
      },
      { b: new Uint8Array([1]) },
      { n: Object(1) as unknown },
    ]) {
      expectInvariantCode(() => canonicalJsonStringify(bad), "PGCANON_NON_PLAIN_CANONICAL_JSON");
    }
    // Commands differing only by a Date can no longer collide on `{}`.
    expectInvariantCode(
      () => canonicalJsonStringify({ $pgcanon_bigint: "1" }),
      "PGCANON_RESERVED_CANONICAL_KEY",
    );
    expect(canonicalJsonStringify(1n)).toBe('{"$pgcanon_bigint":"1"}');
    expect(canonicalJsonStringify({ a: 1n })).toBe('{"a":{"$pgcanon_bigint":"1"}}');
    const sparse: unknown[] = [1];
    sparse[2] = 3;
    expectInvariantCode(() => canonicalJsonStringify(sparse), "PGCANON_UNDEFINED_CANONICAL_JSON");

    const nullProto = Object.assign(Object.create(null) as Record<string, unknown>, { b: 2, a: 1 });
    expect(canonicalJsonStringify(nullProto)).toBe('{"a":1,"b":2}');

    // U+FFFF (BMP) sorts BEFORE U+1F600 by code point; UTF-16 code-unit sort inverts them.
    const emoji = "\u{1F600}";
    const bmpMax = "\uFFFF";
    expect([emoji, bmpMax].sort()).toEqual([emoji, bmpMax]);
    expect([emoji, bmpMax].sort(compareCodePoints)).toEqual([bmpMax, emoji]);
    expect(canonicalJsonStringify({ [emoji]: 1, [bmpMax]: 2 })).toBe(
      `{${JSON.stringify(bmpMax)}:2,${JSON.stringify(emoji)}:1}`,
    );
  });

  it("never treats { issues: [] } (or a value-less result) as a successful validation", async () => {
    const emptyIssues = {
      "~standard": { version: 1 as const, vendor: "t", validate: () => ({ issues: [] }) },
    };
    const res = await validateStandardSchema(emptyIssues, { a: 1 });
    expect(res.ok).toBe(false);
    const noValue = {
      "~standard": {
        version: 1 as const,
        vendor: "t",
        validate: () => ({}) as unknown as { readonly value: unknown },
      },
    };
    expect((await validateStandardSchema(noValue, 1)).ok).toBe(false);
    const good = {
      "~standard": { version: 1 as const, vendor: "t", validate: (v: unknown) => ({ value: v }) },
    };
    expect(await validateStandardSchema(good, 7)).toEqual({ ok: true, value: 7 });
  });
});

describe("Audit remediation: anchors, OCC, touched tables, scopeLock defaults, unsafeSql trace (D5/D13/M6/L4)", () => {
  const scope = asTenant(TENANT_ID, USER_ID);

  it("defaults scopeLock assertExactlyOne to true and requires write strength on counter anchors", async () => {
    const tr = lockedTransition(testGraph, {
      name: "d13.default_cardinality",
      scopes: ["tenant"],
      touchesTables: ["tenant_members"],
      output: okShape,
      locks: () => [{ kind: "scopeLock", table: "tenants", where: { id: TENANT_ID } }],
      loadState: async () => ({}),
      decide: () => ({ kind: "notFound" }),
    });
    const fake = makeFakeDriver(async (sql) =>
      sql.includes("app.enter_tenant_user") ? tenantEntry("owner") : EMPTY,
    );
    await expectAsyncInvariantCode(
      () => apply(fake.driver, tr, scope, {}),
      "PGCANON_ANCHOR_LOCK_CARDINALITY",
    );

    const weak = lockedTransition(testGraph, {
      name: "d13.weak_anchor",
      scopes: ["tenant"],
      touchesTables: ["tenant_members"],
      output: okShape,
      locks: () => [
        { kind: "scopeLock", table: "tenants", where: { id: TENANT_ID }, strength: "FOR SHARE" },
      ],
      loadState: async () => ({}),
      decide: () => ({ kind: "notFound" }),
    });
    await expectAsyncInvariantCode(
      () => apply(fake.driver, weak, scope, {}),
      "PGCANON_WEAK_ANCHOR_LOCK",
    );
  });

  it("verifies footprint anchors generically: exact declared advisory key, exclusive for aggregate-root writers", () => {
    const fpGraph = defineGraph({
      tenants: testGraph.tables.tenants,
      proposals: testGraph.tables.proposals,
      proposal_lines: testGraph.tables.proposal_lines,
    }).invariants([
      {
        kind: "footprint",
        name: "proposal_seal",
        anchor: "advisory:fp:seal:<tenant_id>",
        covers: ["proposals", "proposal_lines"],
        errorCode: "nothingToSeal",
      },
    ]);
    const mk = (name: string, touches: readonly string[]) =>
      sqlTransition(fpGraph, {
        name,
        scopes: ["tenant"],
        touchesTables: touches,
        output: okShape,
        execute: async () => ({ kind: "applied", value: { ok: true } }),
      });
    const root = mk("fp.root", ["proposals"]);
    const leaf = mk("fp.leaf", ["proposal_lines"]);
    const runtime = { tenantId: TENANT_ID, userId: USER_ID };
    const key = `fp:seal:${TENANT_ID}`;

    expectInvariantCode(
      () => assertCounterAnchorsLocked(leaf, [], "tenant", runtime),
      "PGCANON_MISSING_FOOTPRINT_ANCHOR",
    );
    expectInvariantCode(
      () =>
        assertCounterAnchorsLocked(
          leaf,
          [{ kind: "advisoryLock", key: "fp:seal:some-other-tenant" }],
          "tenant",
          runtime,
        ),
      "PGCANON_MISSING_FOOTPRINT_ANCHOR",
    );
    expectInvariantCode(
      () =>
        assertCounterAnchorsLocked(
          root,
          [{ kind: "advisoryLock", key, shared: true }],
          "tenant",
          runtime,
        ),
      "PGCANON_SHARED_FOOTPRINT_ANCHOR",
    );
    expect(() =>
      assertCounterAnchorsLocked(
        leaf,
        [{ kind: "advisoryLock", key, shared: true }],
        "tenant",
        runtime,
      ),
    ).not.toThrow();
    expect(() =>
      assertCounterAnchorsLocked(root, [{ kind: "advisoryLock", key }], "tenant", runtime),
    ).not.toThrow();
    expect(() =>
      assertCounterAnchorsLocked(root, [], "tenant", runtime, "SERIALIZABLE"),
    ).not.toThrow();
    expectInvariantCode(
      () => assertCounterAnchorsLocked(root, [{ kind: "advisoryLock", key }], "tenant", {}),
      "PGCANON_FOOTPRINT_ANCHOR_TEMPLATE",
    );
  });

  it("rejects effects on tables outside touchesTables", async () => {
    const tr = sqlTransition(testGraph, {
      name: "d5.undeclared_touch",
      scopes: ["tenant"],
      touchesTables: ["proposals"],
      output: okShape,
      execute: async ({ runEffect }) => {
        await runEffect({
          kind: "update",
          table: "proposal_lines",
          set: { description: "x" },
          where: { id: ID_A },
        });
        return { kind: "applied", value: { ok: true } };
      },
    });
    const fake = makeFakeDriver(async (sql) =>
      sql.includes("app.enter_tenant_user") ? tenantEntry("owner") : EMPTY,
    );
    await expectAsyncInvariantCode(
      () => apply(fake.driver, tr, scope, {}),
      "PGCANON_UNDECLARED_TOUCH",
    );
    expect(fake.queries.some((q) => q.includes("UPDATE public.proposal_lines"))).toBe(false);
  });

  it("maps a zero-row expectedVersion update to StaleVersion (even if execute() swallows it), or NotFound", async () => {
    const tr = sqlTransition(testGraph, {
      name: "m6.occ",
      scopes: ["tenant"],
      touchesTables: ["proposals"],
      output: okShape,
      execute: async ({ runEffect }) => {
        try {
          await runEffect({
            kind: "update",
            table: "proposals",
            set: { title: "New" },
            where: { id: ID_A },
            expectedVersion: { column: "version", value: 1 },
          });
        } catch {
          // Author swallowed the OCC miss.
        }
        return { kind: "applied", value: { ok: true } };
      },
    });
    let currentRows: FakeQueryResult = { rows: [{ version: "3" }], rowCount: 1 };
    const fake = makeFakeDriver(async (sql) => {
      if (sql.includes("app.enter_tenant_user")) return tenantEntry("owner");
      if (sql.includes("stale_version")) return currentRows;
      if (sql.includes("UPDATE public.proposals")) return EMPTY;
      return EMPTY;
    });
    const stale = await apply(fake.driver, tr, scope, {});
    expect(stale.status === "rejected" && stale.reason).toEqual({
      kind: "StaleVersion",
      expected: 1,
      current: 3,
    });
    expect(fake.queries).not.toContain("COMMIT");

    currentRows = EMPTY;
    const missing = await apply(fake.driver, tr, scope, {});
    expect(missing.status === "rejected" && missing.reason).toEqual({ kind: "NotFound" });
  });

  it("traces the unsafeSql body with every parameter redacted", async () => {
    const fake = makeFakeDriver(async (sql) => {
      if (sql.includes("app.enter_tenant_user")) return tenantEntry("owner");
      if (sql.includes("secret_lookup")) return { rows: [{ v: "hello" }], rowCount: 1 };
      return EMPTY;
    });
    const traces: SqlTraceEvent[] = [];
    const res = await unsafeSql(
      fake.driver,
      scope,
      "SELECT 'hello'::text AS v /* secret_lookup */ WHERE $1::text IS NOT NULL",
      ["alice@example.com"],
      codecs.text,
      { operation: "l4.unsafe", onTrace: (e) => traces.push(e) },
    );
    expect(res.status === "applied" && res.value).toEqual(["hello"]);
    const body = traces.find((t) => t.phase === "body");
    expect(body?.sql).toContain("secret_lookup");
    expect(body?.redactedParams).toEqual(["[REDACTED]"]);
    expect(JSON.stringify(traces)).not.toContain("alice@example.com");
  });
});

describe("Audit remediation: atomic isolation + shared receipts (D2) and receipt protocol (D7)", () => {
  const scope = asTenant(TENANT_ID, USER_ID);
  const rcStep = sqlTransition(testGraph, {
    name: "d2.rc_step",
    scopes: ["tenant"],
    touchesTables: ["proposals"],
    output: okShape,
    execute: async () => ({ kind: "applied", value: { ok: true } }),
  });
  const serializableStep = sqlTransition(testGraph, {
    name: "d2.serializable_step",
    scopes: ["tenant"],
    isolation: "SERIALIZABLE",
    touchesTables: ["proposals"],
    output: okShape,
    execute: async () => ({ kind: "applied", value: { ok: true } }),
  });
  const keyedStep = (key: string) =>
    sqlTransition(testGraph, {
      name: `d2.keyed_${key}`,
      scopes: ["tenant"],
      touchesTables: ["proposals"],
      output: okShape,
      idempotency: () => ({ key, canonicalInput: { k: key } }),
      execute: async () => ({ kind: "applied", value: { ok: true } }),
    });

  it("rejects serializable receipt lookups and invalid retry/timeout options before checkout", async () => {
    const fake = makeFakeDriver(async () => EMPTY);
    const keyedSerializable = sqlTransition(testGraph, {
      name: "wave4b.serial_key",
      scopes: ["tenant"],
      isolation: "SERIALIZABLE",
      touchesTables: ["proposals"],
      output: okShape,
      idempotency: () => ({ key: "serial", canonicalInput: {} }),
      execute: async () => ({ kind: "applied", value: { ok: true } }),
    });
    for (const run of [
      () => apply(fake.driver, keyedSerializable, scope, {}),
      () =>
        atomic(fake.driver, scope, [
          [serializableStep as never, {}],
          [keyedStep("x") as never, {}],
        ]),
      () =>
        atomic(fake.driver, scope, [[serializableStep as never, {}]], {
          idempotency: { key: "serial", canonicalInput: {} },
        }),
    ]) {
      await expect(run()).rejects.toMatchObject({
        code: "PGCANON_SERIALIZABLE_IDEMPOTENCY_UNSUPPORTED",
      });
    }
    await expectAsyncInvariantCode(
      () => apply(fake.driver, rcStep, scope, {}, { maxRetries: -1 }),
      "PGCANON_INVALID_MAX_RETRIES",
    );
    await expectAsyncInvariantCode(
      () => preview(fake.driver, rcStep, scope, {}, { lockTimeoutMs: 0 }),
      "PGCANON_INVALID_LOCK_TIMEOUT",
    );
    await expectAsyncInvariantCode(
      () =>
        atomic(fake.driver, scope, [[rcStep as never, {}]], {
          maxRetries: Number.POSITIVE_INFINITY,
        }),
      "PGCANON_INVALID_MAX_RETRIES",
    );
    expect(fake.destroyed).toEqual([]);
  });

  it.each(["apply", "atomic"])(
    "pins the first receipt decision, codec, and fingerprint across %s retries",
    async (mode) => {
      for (const keyed of [true, false]) {
        let decisions = 0;
        const canonicalInput = { version: 1 };
        const output = { ...okShape };
        const step = sqlTransition(testGraph, {
          name: "wave4b.receipt",
          scopes: ["tenant"],
          touchesTables: ["proposals"],
          output,
          idempotency: () => {
            decisions++;
            return (decisions === 1) === keyed ? { key: "first", canonicalInput } : undefined;
          },
          execute: async () => ({ kind: "applied", value: { ok: true } }),
        });
        const fake = makeFakeDriver(async (sql, _params, attempt) => {
          if (sql.includes("app.enter_tenant_user")) return tenantEntry("owner");
          if (sql.includes("receipt.insert")) return { rows: [{ id: ID_B }], rowCount: 1 };
          if (sql === "COMMIT" && attempt === 0) {
            canonicalInput.version++;
            output.toWire = () => {
              throw new Error("changed output codec");
            };
            output.fromWire = () => {
              throw new Error("changed output codec");
            };
            throw Object.assign(new Error("serialization"), { code: "40001" });
          }
          return EMPTY;
        });
        const result =
          mode === "apply"
            ? await apply(fake.driver, step, scope, {})
            : await atomic(fake.driver, scope, [[step as never, {}]]);
        expect(result.status).toBe("applied");
        expect(decisions).toBe(1);
        const inserts = fake.calls.filter((call) => call.sql.includes("receipt.insert"));
        expect(inserts).toHaveLength(keyed ? 2 : 0);
        for (const insert of inserts) {
          expect(insert.params?.[4]).toBe("first");
          expect(insert.params?.[5]).toBe(
            computeCommandFingerprint(
              mode === "apply"
                ? { version: 1 }
                : {
                    compositionKeyInput: { version: 1 },
                    steps: [{ transition: step.name, input: {} }],
                  },
            ),
          );
        }
      }
    },
  );

  it.each(["apply", "atomic"])(
    "limits %s receipt retries to inserts on the configured schema and table",
    async (mode) => {
      // A different table can have an identically named unique constraint.
      const graph = testGraph.receipts({
        table: "billing.receipts",
        uniqueConstraint: "la_tenant_code_unique",
      });
      for (const fault of ["body", "schema", "table", "commit", "receipt"]) {
        const collision = Object.assign(new Error("duplicate"), {
          code: "23505",
          constraint: "la_tenant_code_unique",
          schema: fault === "schema" ? "elsewhere" : "billing",
          table: fault === "table" ? "other_receipts" : "receipts",
        });
        const step = sqlTransition(graph, {
          name: "wave4b.collision",
          scopes: ["tenant"],
          touchesTables: ["proposals"],
          output: okShape,
          idempotency: () => ({ key: "same", canonicalInput: {} }),
          onConstraint: { la_tenant_code_unique: "duplicate" },
          execute: async () => {
            if (fault === "body") throw collision;
            return { kind: "applied", value: { ok: true } };
          },
        });
        const fake = makeFakeDriver(async (sql, _params, attempt) => {
          if (sql.includes("app.enter_tenant_user")) return tenantEntry("owner");
          if (sql === "COMMIT" && fault === "commit") throw collision;
          if (sql.includes("receipt.insert")) {
            if (attempt === 0 && fault !== "commit") throw collision;
            return { rows: [{ id: ID_B }], rowCount: 1 };
          }
          return EMPTY;
        });
        const result =
          mode === "apply"
            ? await apply(fake.driver, step, scope, {})
            : await atomic(fake.driver, scope, [[step as never, {}]]);
        expect(fake.destroyed, fault).toHaveLength(fault === "receipt" ? 2 : 1);
        expect(result).toMatchObject(
          fault === "receipt"
            ? { status: "applied" }
            : { status: "rejected", reason: { kind: "ConstraintViolation", code: "duplicate" } },
        );
      }
    },
  );

  it("runs SERIALIZABLE when any step requires it", async () => {
    const fake = makeFakeDriver(async (sql) =>
      sql.includes("app.enter_tenant_user") ? tenantEntry("owner") : EMPTY,
    );
    const res = await atomic(fake.driver, scope, [
      [rcStep as never, {}],
      [serializableStep as never, {}],
    ]);
    expect(res.status).toBe("applied");
    expect(fake.queries.find((q) => q.includes("BEGIN"))).toContain(
      "BEGIN ISOLATION LEVEL SERIALIZABLE READ WRITE",
    );
  });

  it("executes the shared receipt protocol for keyed steps, replays, and fails closed on conflicting descriptors", async () => {
    const step = keyedStep("k1");
    let stored: FakeQueryResult = EMPTY;
    const fake = makeFakeDriver(async (sql) => {
      if (sql.includes("app.enter_tenant_user")) return tenantEntry("owner");
      if (sql.includes("receipt.lookup")) return stored;
      if (sql.includes("receipt.insert")) return { rows: [{ id: ID_B }], rowCount: 1 };
      return EMPTY;
    });
    const receiptTraces: string[] = [];
    const first = await atomic(
      fake.driver,
      scope,
      [
        [step as never, {}],
        [rcStep as never, {}],
      ],
      {
        onTrace: (e) => {
          if (e.label.includes("receipt")) receiptTraces.push(`${e.phase}:${e.label}`);
        },
      },
    );
    expect(first.status === "applied" && first.receiptId).toBe(ID_B);
    expect(receiptTraces).toEqual([
      "envelope:atomic:d2.keyed_k1:d2.rc_step.receipt_lock",
      "body:atomic:d2.keyed_k1:d2.rc_step.receipt_lookup",
      "body:atomic:d2.keyed_k1:d2.rc_step.receipt_insert",
    ]);
    expect(fake.queries.some((q) => q.includes("receipt.advisory_lock"))).toBe(true);
    expect(fake.queries.some((q) => q.includes("receipt.lookup"))).toBe(true);
    expect(fake.queries.some((q) => q.includes("receipt.insert"))).toBe(true);
    const insertCall = fake.calls.find((c) => c.sql.includes("receipt.insert"));
    expect(insertCall?.params?.[3]).toBe("atomic(d2.keyed_k1+d2.rc_step)");
    expect(JSON.parse(String(insertCall?.params?.[8]))).toEqual([{ ok: true }, { ok: true }]);

    stored = {
      rows: [
        {
          id: ID_B,
          command_fingerprint: computeCommandFingerprint({
            compositionKeyInput: { k: "k1" },
            steps: [
              { transition: step.name, input: {} },
              { transition: rcStep.name, input: {} },
            ],
          }),
          fingerprint_version: "1",
          outcome_schema_version: "1",
          outcome_json: JSON.stringify([{ ok: true }, { ok: true }]),
        },
      ],
      rowCount: 1,
    };
    const replay = await atomic(fake.driver, scope, [
      [step as never, {}],
      [rcStep as never, {}],
    ]);
    expect(replay.status).toBe("replayed");
    if (replay.status === "replayed") {
      expect(replay.value).toEqual([{ ok: true }, { ok: true }]);
      expect(replay.receiptId).toBe(ID_B);
    }

    await expectAsyncInvariantCode(
      () =>
        atomic(fake.driver, scope, [
          [keyedStep("k1") as never, {}],
          [keyedStep("k2") as never, {}],
        ]),
      "PGCANON_ATOMIC_IDEMPOTENCY_CONFLICT",
    );
    await expectAsyncInvariantCode(
      () =>
        atomic(fake.driver, scope, [[keyedStep("k1") as never, {}]], {
          idempotency: { key: "other", canonicalInput: {} },
        }),
      "PGCANON_ATOMIC_IDEMPOTENCY_CONFLICT",
    );
  });

  it("retries on 23505 command_receipts_idempotency_unique and fails closed on outcome_schema_version mismatch", async () => {
    expect(resolveReceiptStore(testGraph)).toEqual({
      table: "public.command_receipts",
      uniqueConstraint: "command_receipts_idempotency_unique",
    });
    const step = keyedStep("race");
    const replayRow = {
      id: ID_B,
      command_fingerprint: computeCommandFingerprint({ k: "race" }),
      fingerprint_version: "1",
      outcome_schema_version: "1",
      outcome_json: JSON.stringify({ ok: true }),
    };
    const race = makeFakeDriver(async (sql, _p, attempt) => {
      if (sql.includes("app.enter_tenant_user")) return tenantEntry("owner");
      if (sql.includes("receipt.lookup")) {
        return attempt === 0 ? EMPTY : { rows: [replayRow], rowCount: 1 };
      }
      if (sql.includes("receipt.insert")) {
        throw Object.assign(new Error("duplicate key"), {
          code: "23505",
          constraint: "command_receipts_idempotency_unique",
        });
      }
      return EMPTY;
    });
    const raced = await apply(race.driver, step, scope, {}, { maxRetries: 1 });
    expect(raced.status).toBe("replayed");

    const versioned = sqlTransition(testGraph, {
      name: "d7.versioned",
      scopes: ["tenant"],
      touchesTables: ["proposals"],
      output: okShape,
      idempotency: () => ({ key: "v", canonicalInput: { k: "v" }, outcomeSchemaVersion: 2 }),
      execute: async () => ({ kind: "applied", value: { ok: true } }),
    });
    const mismatch = makeFakeDriver(async (sql) => {
      if (sql.includes("app.enter_tenant_user")) return tenantEntry("owner");
      if (sql.includes("receipt.lookup")) {
        return {
          rows: [{ ...replayRow, command_fingerprint: computeCommandFingerprint({ k: "v" }) }],
          rowCount: 1,
        };
      }
      return EMPTY;
    });
    await expectAsyncInvariantCode(
      () => apply(mismatch.driver, versioned, scope, {}),
      "PGCANON_RECEIPT_SCHEMA_MISMATCH",
    );
    expect(mismatch.queries).toContain("ROLLBACK");
  });
});

describe("Wave A runtime: 42501 classification, minLsn replica lag, pipeline, and derivedCanAnchors", () => {
  const scope = asTenant(TENANT_ID, USER_ID);
  const simpleProj = defineProjection(testGraph, {
    name: "wave_a.simple_proj",
    from: "proposals",
    cardinality: "many",
    scopes: ["tenant"],
    select: ({ cols }) => ({ id: cols.id, title: cols.title }),
    orderBy: ({ cols }) => [expr.asc(cols.id)],
    limit: 10,
  });
  const simpleTr = sqlTransition(testGraph, {
    name: "wave_a.simple_tr",
    scopes: ["tenant"],
    touchesTables: ["proposals"],
    output: okShape,
    execute: async ({ runEffect }) => {
      await runEffect({
        kind: "update",
        table: "proposals",
        set: { title: "Updated" },
        where: { id: ID_A },
      });
      return { kind: "applied", value: { ok: true } };
    },
    evaluateCan: async ({ read }) => {
      await read.query("SELECT id FROM public.proposals LIMIT 1");
      return { allowed: true };
    },
  });

  it("rejects invalid read retries before checkout", async () => {
    const fake = makeFakeDriver(async () => EMPTY);
    await expectAsyncInvariantCode(
      () => runProjection(fake.driver, simpleProj, scope, {}, { maxRetries: 1.5 }),
      "PGCANON_INVALID_MAX_RETRIES",
    );
    expect(fake.destroyed).toEqual([]);
  });

  it("classifies 42501 RLS/auth denials as forbidden and broken GRANTs as misconfig loudly", async () => {
    const mkErr = (code: string, message: string) => Object.assign(new Error(message), { code });
    expect(classifyInsufficientPrivilege(mkErr("P0403", "denied"))).toBe("forbidden");
    expect(
      classifyInsufficientPrivilege(
        mkErr("42501", 'new row violates row-level security policy for table "proposals"'),
      ),
    ).toBe("forbidden");
    expect(
      classifyInsufficientPrivilege(mkErr("42501", "Role viewer does not satisfy required roles")),
    ).toBe("forbidden");
    expect(classifyInsufficientPrivilege(mkErr("42501", "System audit proof rejected"))).toBe(
      "forbidden",
    );
    expect(
      classifyInsufficientPrivilege(mkErr("42501", "app.enter_share_token access denied")),
    ).toBe("forbidden");

    for (const obj of ["table", "column", "function", "schema", "sequence", "view", "relation"]) {
      expect(
        classifyInsufficientPrivilege(mkErr("42501", `permission denied for ${obj} foo`)),
      ).toBe("misconfig");
    }
    expect(classifyInsufficientPrivilege(mkErr("42501", "mystery privilege failure"))).toBe(
      "misconfig",
    );

    const brokenGrant = makeFakeDriver(async (sql) => {
      if (sql.includes("app.enter_tenant_user")) return tenantEntry("owner");
      if (sql.includes("proposals")) {
        throw mkErr("42501", "permission denied for table proposals");
      }
      return EMPTY;
    });
    await expectAsyncInvariantCode(
      () => runProjection(brokenGrant.driver, simpleProj, scope, {}),
      "PGCANON_PRIVILEGE_MISCONFIG",
    );
    await expectAsyncInvariantCode(
      () => apply(brokenGrant.driver, simpleTr, scope, {}),
      "PGCANON_PRIVILEGE_MISCONFIG",
    );
    await expectAsyncInvariantCode(
      () => can(brokenGrant.driver, simpleTr, scope, {}),
      "PGCANON_PRIVILEGE_MISCONFIG",
    );

    const rlsDeny = makeFakeDriver(async (sql) => {
      if (sql.includes("app.enter_tenant_user")) return tenantEntry("owner");
      if (sql.includes("proposals")) {
        throw mkErr("42501", 'new row violates row-level security policy for table "proposals"');
      }
      return EMPTY;
    });
    const readDenied = await runProjection(rlsDeny.driver, simpleProj, scope, {});
    expect(readDenied.status === "failed" && readDenied.reason).toEqual({ kind: "Forbidden" });
    const writeDenied = await apply(rlsDeny.driver, simpleTr, scope, {});
    expect(writeDenied.status === "rejected" && writeDenied.reason).toEqual({ kind: "Forbidden" });
    const canDenied = await can(rlsDeny.driver, simpleTr, scope, {});
    expect(canDenied.status === "ok" && canDenied.value).toEqual({
      allowed: false,
      reason: { kind: "Forbidden" },
    });
  });

  it("routes minLsn via selectConnectionForLsn and reports typed ReplicaLag on lagging standby", async () => {
    const selectedLsns: string[] = [];
    let standbyState: {
      readonly inRecovery: string;
      readonly replayedLsn: string | null;
      readonly caughtUp: string;
    } = { inRecovery: "t", replayedLsn: "0/1000", caughtUp: "f" };

    const driver: PgReplicaRoutingDriver = {
      async query() {
        return { rows: [], rowCount: 0 };
      },
      async selectConnectionForLsn(minLsn: string) {
        selectedLsns.push(minLsn);
        return {
          async query<TRow>(sql: string) {
            if (sql.includes("pg_is_in_recovery")) {
              return {
                rows: [
                  {
                    in_recovery: standbyState.inRecovery,
                    replayed_lsn: standbyState.replayedLsn,
                    caught_up: standbyState.caughtUp,
                  },
                ] as unknown as readonly TRow[],
                rowCount: 1,
                command: "SELECT",
              };
            }
            if (sql.includes("app.enter_tenant_user")) {
              return tenantEntry("owner") as unknown as {
                readonly rows: readonly TRow[];
                readonly rowCount: number;
                readonly command: string;
              };
            }
            if (sql.includes("FROM public.proposals")) {
              return {
                rows: [{ id: ID_A, title: "Caught up" }] as unknown as readonly TRow[],
                rowCount: 1,
                command: "SELECT",
              };
            }
            return { rows: [] as readonly TRow[], rowCount: 0, command: inferCommandTag(sql) };
          },
          release() {},
        };
      },
      async connect() {
        throw new Error("Expected selectConnectionForLsn to be called when minLsn is provided");
      },
      async close() {},
    };

    const lagged = await runProjection(driver, simpleProj, scope, {}, { minLsn: "0/2000" });
    expect(selectedLsns).toEqual(["0/2000"]);
    expect(lagged.status).toBe("failed");
    if (lagged.status === "failed") {
      expect(lagged.reason).toEqual({
        kind: "ReplicaLag",
        requiredLsn: "0/2000",
        replayedLsn: "0/1000",
      });
    }

    standbyState = { inRecovery: "t", replayedLsn: null, caughtUp: "f" };
    const nullReplay = await runProjection(driver, simpleProj, scope, {}, { minLsn: "0/2000" });
    expect(nullReplay.status === "failed" && nullReplay.reason).toEqual({
      kind: "ReplicaLag",
      requiredLsn: "0/2000",
      replayedLsn: null,
    });

    standbyState = { inRecovery: "t", replayedLsn: "0/3000", caughtUp: "t" };
    const caughtUp = await runProjection(driver, simpleProj, scope, {}, { minLsn: "0/2000" });
    expect(caughtUp.status).toBe("ok");
    if (caughtUp.status === "ok") {
      expect(caughtUp.value).toEqual([{ id: ID_A, title: "Caught up" }]);
    }

    await expectAsyncInvariantCode(
      () => runProjection(driver, simpleProj, scope, {}, { minLsn: "not-an-lsn" }),
      "PGCANON_INVALID_LSN",
    );
  });

  it("falls back cleanly when driver lacks pipeline() and fails closed on pipelined COMMIT tag mismatch", async () => {
    const seqFallback = makeFakeDriver(async (sql) => {
      if (sql.includes("app.enter_tenant_user")) return tenantEntry("owner");
      if (sql.includes("FROM public.proposals")) {
        return { rows: [{ id: ID_A, title: "Seq" }], rowCount: 1 };
      }
      return EMPTY;
    });
    const seqRes = await runProjection(
      seqFallback.driver,
      simpleProj,
      scope,
      {},
      { pipeline: true },
    );
    expect(seqRes.status === "ok" && seqRes.value).toEqual([{ id: ID_A, title: "Seq" }]);

    const badCommitDriver: PgDriver = {
      async query() {
        return { rows: [], rowCount: 0 };
      },
      async connect() {
        return {
          async query() {
            return { rows: [], rowCount: 0, command: "ROLLBACK" };
          },
          async pipeline(stmts) {
            return stmts.map((s) => {
              if (s.sql.includes("app.enter_tenant_user")) {
                return {
                  rows: [{ now_utc: NOW, actor_role: "owner" }],
                  rowCount: 1,
                  command: "SELECT",
                };
              }
              if (s.sql === "COMMIT") {
                return { rows: [], rowCount: 0, command: "ROLLBACK" };
              }
              return { rows: [], rowCount: 0, command: inferCommandTag(s.sql) };
            });
          },
          release() {},
        };
      },
      async close() {},
    };
    await expectAsyncInvariantCode(
      () => runProjection(badCommitDriver, simpleProj, scope, {}, { pipeline: true }),
      "PGCANON_UNEXPECTED_COMMIT_TAG",
    );
  });

  it("validates derivedCanAnchors invariant names and missing predicate params", async () => {
    expectInvariantCode(
      () =>
        sqlTransition(testGraph, {
          name: "bad.derived_inv",
          scopes: ["tenant"],
          touchesTables: ["tenant_members"],
          output: okShape,
          derivedCanAnchors: [
            {
              invariantName: "does_not_exist",
              where: ({ runtime }) => (runtime.tenantId ? { id: runtime.tenantId } : null),
              guard: "lastOwner",
            },
          ],
          execute: async () => ({ kind: "rejected", reason: { kind: "NotFound" } }),
        }),
      "PGCANON_UNKNOWN_INVARIANT",
    );

    const paramGraph = defineGraph({
      tenants: testGraph.tables.tenants,
      tenant_members: testGraph.tables.tenant_members,
    }).invariants([
      {
        kind: "counterOnAnchor",
        name: "owner_cap",
        anchorTable: "tenants",
        counterColumn: "owner_count",
        sourceTable: "tenant_members",
        ownerRole: "invariant_owner",
        triggerName: "trg_owner_cap",
        constraintName: "tenants_last_owner",
        readPredicateSql: "owner_count + $delta >= 1",
        recomputeSql: "SELECT 1",
      },
    ]);
    const needsParam = sqlTransition(paramGraph, {
      name: "bad.missing_pred_param",
      scopes: ["tenant"],
      touchesTables: ["tenant_members"],
      output: okShape,
      derivedCanAnchors: [
        {
          invariantName: "owner_cap",
          where: ({ runtime }) => (runtime.tenantId ? { id: runtime.tenantId } : null),
          guard: "lastOwner",
        },
      ],
      execute: async () => ({ kind: "rejected", reason: { kind: "NotFound" } }),
    });
    const fake = makeFakeDriver(async (sql) =>
      sql.includes("app.enter_tenant_user") ? tenantEntry("owner") : EMPTY,
    );
    await expectAsyncInvariantCode(
      () => can(fake.driver, needsParam, scope, {}),
      "PGCANON_MISSING_PREDICATE_PARAM",
    );
  });

  it("rejects ambiguous derivedCanAnchors queries returning more than one row", async () => {
    const ambigGraph = defineGraph({
      tenants: testGraph.tables.tenants,
      tenant_members: testGraph.tables.tenant_members,
    }).invariants([
      {
        kind: "counterOnAnchor",
        name: "owner_cap",
        anchorTable: "tenants",
        counterColumn: "owner_count",
        sourceTable: "tenant_members",
        ownerRole: "invariant_owner",
        triggerName: "trg_owner_cap",
        constraintName: "tenants_last_owner",
        readPredicateSql: "owner_count >= 1",
        recomputeSql: "SELECT 1",
      },
    ]);
    const tx = sqlTransition(ambigGraph, {
      name: "bad.ambiguous_can_anchor",
      scopes: ["tenant"],
      touchesTables: ["tenant_members"],
      output: okShape,
      derivedCanAnchors: [
        {
          invariantName: "owner_cap",
          where: () => ({}),
          guard: "lastOwner",
        },
      ],
      execute: async () => ({ kind: "rejected", reason: { kind: "NotFound" } }),
    });
    const fake = makeFakeDriver(async (sql) => {
      if (sql.includes("app.enter_tenant_user")) return tenantEntry("owner");
      if (sql.includes("SELECT COALESCE(")) {
        return { rows: [{ allowed: "t" }, { allowed: "t" }], rowCount: 2 };
      }
      return EMPTY;
    });
    await expectAsyncInvariantCode(
      () => can(fake.driver, tx, scope, {}),
      "PGCANON_AMBIGUOUS_CAN_ANCHOR",
    );
  });
});
