/**
 * Core invariant: Pure zero-DB unit tests for the Iteration 3 `Transition`
 * compiler, fail-closed AST assertions, lock strength/order planning,
 * `lockPeers`, `reconcileChildren` (`three-step` & PG 18 `merge`),
 * `definerTransition` validation, sync `decide()` enforcement, `outputShape`
 * wire round-tripping, and operation-owned executor failure/retry/preview
 * semantics against an in-memory fake `PgDriver`.
 */

import { describe, expect, it } from "vitest";
import {
  apply,
  asSystem,
  asTenant,
  asUser,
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
  lockedTransition,
  nullableField,
  outputShape,
  type PgDriver,
  type PgLeasedConnection,
  planLockOrder,
  preview,
  sqlTransition,
} from "../src/index.js";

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
          asSystem("worker").forTenant(TENANT_ID, "sync"),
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

describe("Iteration 3: executor lifecycle, retries, preview & CommitUnknown (fake PgDriver)", () => {
  function makeFakeDriver(
    handler: (
      sql: string,
      params: readonly unknown[] | undefined,
      attemptIdx: number,
    ) => Promise<{ readonly rows: readonly Record<string, unknown>[]; readonly rowCount: number }>,
  ): { readonly driver: PgDriver; readonly queries: string[]; readonly destroyed: boolean[] } {
    const queries: string[] = [];
    const destroyed: boolean[] = [];
    let connCount = 0;

    const driver: PgDriver = {
      async query<TRow>(sql: string, params?: readonly unknown[]) {
        queries.push(sql);
        const res = await handler(sql, params, connCount);
        return res as { readonly rows: readonly TRow[]; readonly rowCount: number };
      },
      async connect(): Promise<PgLeasedConnection> {
        const myAttempt = connCount;
        connCount += 1;
        return {
          async query<TRow>(sql: string, params?: readonly unknown[]) {
            queries.push(sql);
            const res = await handler(sql, params, myAttempt);
            return res as { readonly rows: readonly TRow[]; readonly rowCount: number };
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

  it("rejects async decide() in lockedTransition and missing counter anchor lock", async () => {
    const { driver } = makeFakeDriver(async (sql) => {
      if (sql.includes("app.enter_tenant_user")) {
        return {
          rows: [{ role: "owner", now_utc: "2026-01-01T00:00:00.000000Z" }],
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
        return { rows: [{ now_utc: "2026-01-01T00:00:00.000000Z" }], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    });
    const preRes = await apply(preDrop.driver, simpleTr, asUser(USER_ID), {}, { maxRetries: 1 });
    expect(preRes.status).toBe("applied");
    expect(preDrop.destroyed).toEqual([true, false]);

    // 2. Post-commit socket drop (non-idempotent) -> NEVER retries, returns CommitUnknown!
    const postDrop = makeFakeDriver(async (sql) => {
      if (sql.includes("app.enter_user")) {
        return { rows: [{ now_utc: "2026-01-01T00:00:00.000000Z" }], rowCount: 1 };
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
          rows: [{ role: "owner", now_utc: "2026-01-01T00:00:00.000000Z" }],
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
          rows: [{ role: "owner", now_utc: "2026-01-01T00:00:00.000000Z" }],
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
    expect(prevRes.status).toBe("applied");
    expect(previewMock.queries.some((q) => q.includes("pg_try_advisory_xact_lock"))).toBe(true);
    expect(previewMock.queries).toContain("SET CONSTRAINTS ALL IMMEDIATE");
    expect(previewMock.queries).toContain("ROLLBACK");
    expect(previewMock.queries).not.toContain("COMMIT");

    // 4. preview() when pg_try_advisory_xact_lock returns false -> immediate Contended(55P03)
    const contendedPreviewMock = makeFakeDriver(async (sql) => {
      if (sql.includes("app.enter_tenant_user")) {
        return {
          rows: [{ role: "owner", now_utc: "2026-01-01T00:00:00.000000Z" }],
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
