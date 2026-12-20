/**
 * Core invariant: Exhaustive `expectTypeOf`, pure unit (`dryRunDecide`,
 * `runProjectionOnConn`, poison tracking, validation delegation), and live
 * PostgreSQL 18.7 tests for the fluent `transition(graph, name)` builder,
 * graph-typed `effects`, and projection-backed `read.readProjection(...)`.
 */

import { afterEach, describe, expect, expectTypeOf, inject, it } from "vitest";
import { runProjectionOnConn } from "../src/exec-read.js";
import {
  apply,
  asTenant,
  asUser,
  can,
  canApply,
  codecs,
  col,
  createPgDriver,
  defineGraph,
  defineProjection,
  defineTable,
  dryRunDecide,
  expr,
  isPgCanonInvariantError,
  nullableField,
  outputShape,
  type PgConnection,
  type PgDriver,
  type PgInstant,
  type PgLeasedConnection,
  preview,
  type SqlTraceEvent,
  type StandardSchemaV1,
  type Transition,
  transition,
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

const TENANT_ID = "01970000-0000-7000-8000-000000000001";
const USER_ID = "01970000-0000-7000-8000-000000000002";
const PROPOSAL_ID = "01970000-0000-7000-8000-000000000010";
const LINE_ID_1 = "01970000-0000-7000-8000-000000000021";
const LINE_ID_2 = "01970000-0000-7000-8000-000000000022";

const builderGraph = defineGraph({
  tenants: defineTable("tenants", {
    scope: { kind: "tenant", tenantKey: "id" },
    lifecycle: { kind: "mutable" },
    columns: {
      id: col.uuid().default(),
      name: col.text(),
      owner_count: col.integer().default(),
      created_at: col.timestamptz().default(),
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
    grants: { app_web: { select: true, insert: true, update: ["role"], delete: true } },
  }),
  proposals: defineTable("proposals", {
    scope: { kind: "tenant" },
    lifecycle: { kind: "mutable" },
    columns: {
      tenant_id: col.uuid(),
      id: col.uuid().default(),
      customer_code: col.text(),
      title: col.text(),
      notes: col.text().nullable(),
      status: col.enum("draft", "sent", "approved").default(),
      version: col.integer().default(),
      total_minor: col.bigint().default(),
      credited_minor: col.bigint().default(),
      created_by: col.uuid(),
      updated_at: col.timestamptz().default(),
    },
    primaryKey: ["tenant_id", "id"],
    checks: [{ name: "proposals_credited_le_total" }],
    grants: {
      app_web: {
        select: true,
        insert: [
          "tenant_id",
          "id",
          "customer_code",
          "title",
          "notes",
          "status",
          "version",
          "total_minor",
          "created_by",
        ],
        update: ["customer_code", "title", "notes", "version", "total_minor", "updated_at"],
      },
    },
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
    grants: { app_web: { select: true, insert: true, update: true, delete: true } },
  }),
  ledger_entries: defineTable("ledger_entries", {
    scope: { kind: "tenant" },
    lifecycle: { kind: "appendOnly" },
    columns: {
      tenant_id: col.uuid(),
      id: col.uuid().default(),
      transaction_id: col.uuid(),
      account_id: col.uuid(),
      amount_minor: col.bigint(),
      currency: col.text(),
    },
    primaryKey: ["tenant_id", "id"],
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
      pruneFunction: "app.prune_outbox_messages",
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
})
  .relations({
    proposals: {
      lines: {
        kind: "many",
        fromTable: "proposals",
        fromColumns: ["tenant_id", "id"],
        toTable: "proposal_lines",
        toColumns: ["tenant_id", "proposal_id"],
      },
    },
  })
  .invariants([
    {
      kind: "counterOnAnchor",
      name: "tenants_last_owner",
      anchorTable: "tenants",
      counterColumn: "owner_count",
      sourceTable: "tenant_members",
      ownerRole: "invariant_owner",
      triggerName: "tenant_members_sync_owner_count",
      constraintName: "tenants_last_owner",
      readPredicateSql: "owner_count - 1 >= 1",
      recomputeSql: "SELECT count(*)::int FROM public.tenant_members WHERE role = 'owner'",
    },
    {
      kind: "counterOnAnchor",
      name: "proposals_credit_cap",
      anchorTable: "proposals",
      counterColumn: "credited_minor",
      sourceTable: "credit_adjustments",
      ownerRole: "invariant_owner",
      triggerName: "credit_adjustments_sync_credited_minor",
      constraintName: "proposals_credited_le_total",
      readPredicateSql: "credited_minor + $amount <= total_minor",
      recomputeSql: "SELECT 0::bigint",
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
      name: "plain_helper",
      argTypes: ["text"],
      owner: "migrator",
      securityDefiner: false,
      searchPath: ["pg_catalog", "app", "pg_temp"],
      executeRoles: ["app_web"],
    },
  ]);

const proposalIdSchema: StandardSchemaV1<{ readonly proposalId: string }> = {
  "~standard": {
    version: 1,
    vendor: "pgcanon-test",
    validate(raw) {
      const v = raw as { readonly proposalId?: unknown } | null;
      if (!v || typeof v.proposalId !== "string" || v.proposalId === "") {
        return { issues: [{ path: ["proposalId"], message: "proposalId required" }] };
      }
      return { value: { proposalId: v.proposalId } };
    },
  },
};

const transformingSchema: StandardSchemaV1<
  { readonly rawTitle: string },
  { readonly title: string; readonly normalized: true }
> = {
  "~standard": {
    version: 1,
    vendor: "pgcanon-test",
    validate(raw) {
      const v = raw as { readonly rawTitle?: unknown } | null;
      if (!v || typeof v.rawTitle !== "string") {
        return { issues: [{ path: ["rawTitle"], message: "rawTitle required" }] };
      }
      return { value: { title: v.rawTitle.trim(), normalized: true } };
    },
  },
};

const proposalWithLinesProjection = defineProjection(builderGraph, {
  name: "test.proposal_with_lines",
  from: "proposals",
  alias: "p",
  cardinality: "one",
  scopes: ["tenant"],
  inputSchema: proposalIdSchema,
  where: ({ cols, params, expr: e }) => e.eq(cols.id, e.param(params.proposalId, codecs.uuid)),
  select: ({ cols, many, expr: e }) => ({
    id: cols.id,
    title: cols.title,
    version: cols.version,
    totalMinor: cols.total_minor,
    lines: many("lines", {
      table: builderGraph.tables.proposal_lines,
      alias: "pl",
      orderBy: ({ cols: lc }) => [e.asc(lc.position), e.asc(lc.id)],
      select: ({ cols: lc }) => ({
        id: lc.id,
        position: lc.position,
        description: lc.description,
      }),
    }),
  }),
});

const proposalLinesProjection = defineProjection(builderGraph, {
  name: "test.proposal_lines",
  from: "proposal_lines",
  alias: "pl",
  cardinality: "many",
  scopes: ["tenant"],
  inputSchema: proposalIdSchema,
  limit: 100,
  where: ({ cols, params, expr: e }) =>
    e.eq(cols.proposal_id, e.param(params.proposalId, codecs.uuid)),
  orderBy: ({ cols, expr: e }) => [e.asc(cols.position), e.asc(cols.id)],
  select: ({ cols }) => ({
    id: cols.id,
    position: cols.position,
    description: cols.description,
  }),
});

describe("transition(graph, name) fluent builder — types & pure invariants", () => {
  it("infers TInput, TScopes, TConstraint, TGuard, TOutput, TState, and typed effects with zero manual type args", () => {
    const lockedTr = transition(builderGraph, "proposals.rename_with_lines")
      .scopes("tenant", "system")
      .requiredRoles("owner", "member")
      .touchesTables("proposals", "outbox_messages")
      .input(proposalIdSchema)
      .guards<"emptyLines" | "frozen">()
      .output(
        outputShape({
          proposalId: codecs.uuid,
          title: codecs.text,
          lineCount: codecs.integer,
          note: nullableField(codecs.text),
          totalMinor: codecs.bigint,
          updatedAt: codecs.timestamptz,
        }),
      )
      .onConstraint({
        proposals_credited_le_total: "BelowCredited",
        tenants_last_owner: "LastOwner",
      })
      .locked({
        locks: ({ input }) => [
          { kind: "scopeLock", table: "proposals", where: { id: input.proposalId } },
        ],
        loadState: async ({ input, read }) => {
          const loaded = await read.readProjection(proposalWithLinesProjection, {
            proposalId: input.proposalId,
          });
          if (loaded === null) return null;
          return {
            title: loaded.title,
            version: loaded.version,
            totalMinor: loaded.totalMinor,
            lineCount: loaded.lines.length,
          };
        },
        decide: ({ state, input, now, effects }) => {
          expectTypeOf(state).toEqualTypeOf<{
            title: string;
            version: number;
            totalMinor: bigint;
            lineCount: number;
          }>();
          expectTypeOf(input).toEqualTypeOf<{ readonly proposalId: string }>();

          if (state.lineCount === 0) {
            return { kind: "guardFailed", guard: "emptyLines" };
          }
          return {
            kind: "apply",
            effects: [
              effects.update(
                "proposals",
                { title: `${state.title}!` },
                { id: input.proposalId },
                { setExprs: { updated_at: expr.now() } },
              ),
              effects.insert("outbox_messages", {
                topic: "proposal.renamed",
                payload_json: { proposalId: input.proposalId },
              }),
            ],
            buildValue: () => ({
              proposalId: input.proposalId,
              title: `${state.title}!`,
              lineCount: state.lineCount,
              note: null,
              totalMinor: state.totalMinor,
              updatedAt: now,
            }),
          };
        },
      });

    expectTypeOf(lockedTr).toEqualTypeOf<
      Transition<
        { readonly proposalId: string },
        {
          readonly proposalId: string;
          readonly title: string;
          readonly lineCount: number;
          readonly note: string | null;
          readonly totalMinor: bigint;
          readonly updatedAt: PgInstant;
        },
        "emptyLines" | "frozen",
        "BelowCredited" | "LastOwner",
        readonly ["tenant", "system"]
      >
    >();

    // `.input(transformingSchema)` infers InferStandardOutput (not input!)
    const transformedTr = transition(builderGraph, "proposals.transformed")
      .scopes("tenant")
      .input(transformingSchema)
      .output(outputShape({ title: codecs.text }))
      .sql({
        execute: async ({ input }) => {
          expectTypeOf(input).toEqualTypeOf<{
            readonly title: string;
            readonly normalized: true;
          }>();
          return { kind: "applied", value: { title: input.title } };
        },
      });
    expectTypeOf(transformedTr).toEqualTypeOf<
      Transition<
        { readonly title: string; readonly normalized: true },
        { readonly title: string },
        never,
        never,
        readonly ["tenant"]
      >
    >();

    // `.input<MyInput>()` sets TInput with no runtime schema; omitted `.input()` defaults to Record<string, never>
    const typedInputTr = transition(builderGraph, "proposals.typed_input")
      .scopes("tenant")
      .input<{ readonly customId: string }>()
      .output(outputShape({ ok: codecs.boolean }))
      .sql({
        execute: async ({ input }) => {
          expectTypeOf(input).toEqualTypeOf<{ readonly customId: string }>();
          return { kind: "applied", value: { ok: true } };
        },
      });
    expect(typedInputTr.inputSchema).toBeUndefined();

    const noInputTr = transition(builderGraph, "proposals.no_input")
      .scopes("invite")
      .output(outputShape({ ok: codecs.boolean }))
      .sql({
        execute: async ({ input }) => {
          expectTypeOf(input).toEqualTypeOf<Record<string, never>>();
          return { kind: "applied", value: { ok: true } };
        },
      });
    expect(noInputTr.inputSchema).toBeUndefined();

    // Typed `effects` inside `.locked()` / `.sql()` statically and dynamically reject forbidden writes
    const checkStaticEffectBans = transition(builderGraph, "test.effect_bans")
      .scopes("tenant")
      .touchesTables("proposals", "outbox_messages", "ledger_entries", "tenants")
      .output(outputShape({ ok: codecs.boolean }))
      .sql({
        execute: async ({ effects }) => {
          expectInvariantCode(
            () =>
              // @ts-expect-error ledger_entries is appendOnly and has no update surface
              effects.update("ledger_entries", { amount_minor: 0n }, { id: PROPOSAL_ID }),
            "PGCANON_APPEND_ONLY_MUTATION",
          );
          expectInvariantCode(
            () =>
              // @ts-expect-error ledger_entries is appendOnly and has no delete surface
              effects.delete("ledger_entries", { id: PROPOSAL_ID }),
            "PGCANON_APPEND_ONLY_MUTATION",
          );
          expectInvariantCode(
            () =>
              effects.insert(
                "outbox_messages",
                { topic: "t", payload_json: {} },
                // @ts-expect-error RETURNING is forbidden on sink tables
                { returning: ["id"] },
              ),
            "PGCANON_SINK_RETURNING",
          );
          expectInvariantCode(
            () =>
              effects.update(
                "tenants",
                // @ts-expect-error tenants.owner_count is maintained by counterOnAnchor
                { owner_count: 2 },
                { id: TENANT_ID },
              ),
            "PGCANON_COUNTER_COLUMN_WRITE",
          );
          return { kind: "applied", value: { ok: true } };
        },
      });
    expect(checkStaticEffectBans.name).toBe("test.effect_bans");

    // Verify dryRunDecide works seamlessly with typed `effects` inside `.locked().decide`!
    const dryOk = dryRunDecide(lockedTr, {
      state: { title: "Alpha", version: 1, totalMinor: 500n, lineCount: 2 },
      input: { proposalId: PROPOSAL_ID },
      scope: asTenant(TENANT_ID, USER_ID),
      runtime: { tenantId: TENANT_ID, userId: USER_ID },
    });
    expect(dryOk.kind).toBe("apply");
    if (dryOk.kind === "apply") {
      expect(dryOk.effects).toHaveLength(2);
      expect(dryOk.effects[0]?.kind).toBe("update");
      expect(dryOk.effects[1]?.kind).toBe("insert");
    }

    const dryGuard = dryRunDecide(lockedTr, {
      state: { title: "Alpha", version: 1, totalMinor: 500n, lineCount: 0 },
      input: { proposalId: PROPOSAL_ID },
      scope: asTenant(TENANT_ID, USER_ID),
      runtime: { tenantId: TENANT_ID, userId: USER_ID },
    });
    expect(dryGuard).toEqual({ kind: "guardFailed", guard: "emptyLines" });
  });

  it("supports immutable builder branching and rejects missing scopes/output + invalid constraint/definer specs", () => {
    const sharedBase = transition(builderGraph, "shared.op").scopes("tenant");
    const branchA = sharedBase
      .touchesTables("tenants")
      .output(outputShape({ id: codecs.uuid }))
      .onConstraint({ tenants_last_owner: "LastOwner" })
      .sql({ execute: async () => ({ kind: "applied", value: { id: TENANT_ID } }) });
    const branchB = sharedBase
      .isolation("SERIALIZABLE")
      .requiredRoles("owner")
      .output(outputShape({ ok: codecs.boolean }))
      .sql({ execute: async () => ({ kind: "applied", value: { ok: true } }) });

    expect(branchA.isolation).toBe("READ COMMITTED");
    expect(branchA.requiredRoles).toBeUndefined();
    expect(branchA.touchesTables).toEqual(["tenants"]);
    expect(branchB.isolation).toBe("SERIALIZABLE");
    expect(branchB.requiredRoles).toEqual(["owner"]);
    expect(branchB.touchesTables).toEqual([]);

    expectInvariantCode(
      () =>
        transition(builderGraph, "bad.no_scopes")
          .output(outputShape({ ok: codecs.boolean }))
          // @ts-expect-error .scopes(...) is required before finalizing
          .sql({ execute: async () => ({ kind: "applied", value: { ok: true } }) }),
      "PGCANON_MISSING_SCOPES",
    );

    expectInvariantCode(
      () =>
        transition(builderGraph, "bad.no_output")
          .scopes("tenant")
          // @ts-expect-error .output(...) is required before finalizing
          .sql({ execute: async () => ({ kind: "applied", value: { ok: true } }) }),
      "PGCANON_MISSING_OUTPUT",
    );

    expectInvariantCode(
      () =>
        transition(builderGraph, " ")
          .scopes("tenant")
          .output(outputShape({ ok: codecs.boolean }))
          .sql({ execute: async () => ({ kind: "applied", value: { ok: true } }) }),
      "PGCANON_EMPTY_TRANSITION_NAME",
    );

    expectInvariantCode(
      () =>
        transition(builderGraph, "bad.constraint")
          .scopes("tenant")
          .touchesTables("tenants")
          .output(outputShape({ ok: codecs.boolean }))
          .onConstraint({ unknown_constraint_name: "Oops" })
          .sql({ execute: async () => ({ kind: "applied", value: { ok: true } }) }),
      "PGCANON_UNKNOWN_CONSTRAINT",
    );

    expectInvariantCode(
      () =>
        transition(builderGraph, "bad.definer_undeclared")
          .scopes("user")
          .output(outputShape({ ok: codecs.boolean }))
          .definer({
            functionName: "app.nope",
            argTypes: ["text"],
            args: () => ["x"],
            selectColumns: [{ sqlExpr: "ok::text", alias: "ok" }],
          }),
      "PGCANON_UNDECLARED_DEFINER_FN",
    );

    expectInvariantCode(
      () =>
        transition(builderGraph, "bad.definer_not_sd")
          .scopes("user")
          .output(outputShape({ ok: codecs.boolean }))
          .definer({
            functionName: "app.plain_helper",
            argTypes: ["text"],
            args: () => ["x"],
            selectColumns: [{ sqlExpr: "ok::text", alias: "ok" }],
          }),
      "PGCANON_NOT_SECURITY_DEFINER",
    );

    // Prevent unsound .input() / .guards() rebinding after dependent steps are attached.
    const baseInputBuilder = transition(builderGraph, "tb.rebind_base")
      .scopes("tenant")
      .input<{ readonly id: string }>()
      .guards<"a">();
    const afterIdem = baseInputBuilder.idempotency(({ input }) => ({
      key: input.id,
      canonicalInput: { id: input.id },
      outcomeSchemaVersion: 1,
    }));
    const afterIdemAndRoles = afterIdem.requiredRoles("owner");
    expectInvariantCode(
      () =>
        // @ts-expect-error cannot rebind .input() after .idempotency()
        afterIdem.input<{ readonly other: number }>(),
      "PGCANON_BUILDER_REBIND",
    );
    expectInvariantCode(
      () =>
        // @ts-expect-error cannot rebind .input() after .idempotency() even via intermediate step
        afterIdemAndRoles.input(proposalIdSchema),
      "PGCANON_BUILDER_REBIND",
    );
    // Original branch before .idempotency() remains freely rebindable.
    expect(() => baseInputBuilder.input<{ readonly ok: boolean }>()).not.toThrow();

    const afterAnchors = baseInputBuilder.derivedCanAnchors([]);
    expectInvariantCode(
      () =>
        // @ts-expect-error cannot rebind .input() after .derivedCanAnchors()
        afterAnchors.input<{ readonly other: number }>(),
      "PGCANON_BUILDER_REBIND",
    );
    expectInvariantCode(
      () =>
        // @ts-expect-error cannot rebind .guards() after .derivedCanAnchors()
        afterAnchors.guards<"b">(),
      "PGCANON_BUILDER_REBIND",
    );

    const afterEvalCan = baseInputBuilder.evaluateCan(async () => ({ allowed: true }));
    expectInvariantCode(
      () =>
        // @ts-expect-error cannot rebind .input() after .evaluateCan()
        afterEvalCan.input(proposalIdSchema),
      "PGCANON_BUILDER_REBIND",
    );
    expectInvariantCode(
      () =>
        // @ts-expect-error cannot rebind .guards() after .evaluateCan()
        afterEvalCan.guards<"b">(),
      "PGCANON_BUILDER_REBIND",
    );
  });

  it("rejects non-fresh terminal objects carrying builder-owned keys and picks only allowed properties", () => {
    const base = transition(builderGraph, "tb.no_terminal_override")
      .scopes("tenant")
      .touchesTables("proposals")
      .output(outputShape({ ok: codecs.boolean }));

    const sneakySqlSpec = {
      execute: async () => ({ kind: "applied" as const, value: { ok: true } }),
      output: outputShape({ forged: codecs.text }),
      scopes: ["system"],
    };
    expectInvariantCode(() => base.sql(sneakySqlSpec), "PGCANON_UNEXPECTED_TERMINAL_KEY");

    const sneakyLockedSpec = {
      locks: () => [],
      loadState: async () => ({}),
      decide: () => ({ kind: "apply" as const, effects: [], buildValue: () => ({ ok: true }) }),
      requiredRoles: ["admin"],
    };
    expectInvariantCode(() => base.locked(sneakyLockedSpec), "PGCANON_UNEXPECTED_TERMINAL_KEY");

    const sneakyDefinerSpec = {
      functionName: "app.create_tenant",
      argTypes: ["text", "uuid"],
      args: () => ["x", TENANT_ID],
      selectColumns: [{ sqlExpr: "ok::text", alias: "ok" }],
      tier: "sql",
    };
    expectInvariantCode(() => base.definer(sneakyDefinerSpec), "PGCANON_UNEXPECTED_TERMINAL_KEY");

    // Unrelated extra keys on a non-fresh object are ignored rather than spread through.
    const extraKeySpec = {
      execute: async () => ({ kind: "applied" as const, value: { ok: true } }),
      harmlessExtra: "ignored",
    };
    const built = base.sql(extraKeySpec);
    expect("harmlessExtra" in (built as unknown as Record<string, unknown>)).toBe(false);
    expect(built.scopes).toEqual(["tenant"]);
  });

  it("runProjectionOnConn executes lateral & batched without BEGIN/COMMIT, counts bodyRoundTrips, validates scope/input, and preserves poison tracking", async () => {
    const issued: string[] = [];
    const traces: SqlTraceEvent[] = [];
    const fakeConn: PgConnection = {
      async query<TRow = Record<string, unknown>>(sql: string) {
        issued.push(sql);
        if (sql.includes("batched.root")) {
          return {
            rows: [
              {
                __pgcanon_pk_0: TENANT_ID,
                __pgcanon_pk_1: PROPOSAL_ID,
                id: PROPOSAL_ID,
                title: "Batched Title",
                version: "2",
                totalMinor: "3000",
              },
            ] as unknown as TRow[],
            rowCount: 1,
            command: "SELECT",
          };
        }
        if (sql.includes("batched.lines")) {
          return {
            rows: [
              {
                __pgcanon_fk_0: TENANT_ID,
                __pgcanon_fk_1: PROPOSAL_ID,
                id: LINE_ID_1,
                position: "1",
                description: "Line 1",
              },
            ] as unknown as TRow[],
            rowCount: 1,
            command: "SELECT",
          };
        }
        return { rows: [] as TRow[], rowCount: 0, command: "SELECT" };
      },
    };

    // 1. Batched plan with 1 root row -> 2 body queries, zero BEGIN/COMMIT
    let bodyQueries = 0;
    const batched = await runProjectionOnConn(
      fakeConn,
      proposalWithLinesProjection,
      asTenant(TENANT_ID, USER_ID),
      { proposalId: PROPOSAL_ID },
      {
        strategy: "batched",
        snapshotIsolated: true,
        runtimeContext: { tenantId: TENANT_ID, userId: USER_ID },
        onBodyQuery: () => {
          bodyQueries += 1;
        },
        onTrace: (ev) => traces.push(ev),
      },
    );
    expect(batched).toEqual({
      id: PROPOSAL_ID,
      title: "Batched Title",
      version: 2,
      totalMinor: 3000n,
      lines: [{ id: LINE_ID_1, position: 1, description: "Line 1" }],
    });
    expect(bodyQueries).toBe(2);
    expect(issued.some((s) => /\b(BEGIN|COMMIT|ROLLBACK|enter_)\b/i.test(s))).toBe(false);
    expect(traces.every((t) => t.phase === "body")).toBe(true);

    // 2. Empty root row for cardinality: "one" returns null and skips batched child query
    bodyQueries = 0;
    const missing = await runProjectionOnConn(
      {
        async query<TRow = Record<string, unknown>>() {
          return { rows: [] as TRow[], rowCount: 0, command: "SELECT" };
        },
      },
      proposalWithLinesProjection,
      asTenant(TENANT_ID, USER_ID),
      { proposalId: PROPOSAL_ID },
      {
        strategy: "batched",
        snapshotIsolated: true,
        runtimeContext: { tenantId: TENANT_ID, userId: USER_ID },
        onBodyQuery: () => {
          bodyQueries += 1;
        },
      },
    );
    expect(missing).toBeNull();
    expect(bodyQueries).toBe(1);

    // 2b. Rejects strategy: "batched" without snapshotIsolated: true
    await expectAsyncInvariantCode(
      () =>
        runProjectionOnConn(
          fakeConn,
          proposalWithLinesProjection,
          asTenant(TENANT_ID, USER_ID),
          {
            proposalId: PROPOSAL_ID,
          },
          {
            strategy: "batched",
            runtimeContext: { tenantId: TENANT_ID, userId: USER_ID },
          },
        ),
      "PGCANON_BATCHED_REQUIRES_SNAPSHOT",
    );

    // 3. Rejects unauthorized scope & invalid Standard Schema input
    await expectAsyncInvariantCode(
      () =>
        runProjectionOnConn(fakeConn, proposalWithLinesProjection, asUser(USER_ID), {
          proposalId: PROPOSAL_ID,
        }),
      "PGCANON_SCOPE_NOT_ALLOWED",
    );
    await expectAsyncInvariantCode(
      () =>
        runProjectionOnConn(fakeConn, proposalWithLinesProjection, asTenant(TENANT_ID, USER_ID), {
          proposalId: "",
        }),
      "PGCANON_INVALID_PROJECTION_INPUT",
    );

    // 4. Poison tracking: catching a failed read.readProjection() inside loadState still aborts!
    const rootErr = Object.assign(new Error("simulated read failure"), { code: "XX000" });
    let secondaryErr: unknown;
    const poisonDriver: PgDriver = {
      async connect(): Promise<PgLeasedConnection> {
        return {
          async query<TRow = Record<string, unknown>>(sql: string) {
            if (sql.includes("enter_tenant_user")) {
              return {
                rows: [
                  {
                    now_utc: "2026-01-01T00:00:00.000000Z",
                    actor_role: "owner",
                  },
                ] as unknown as TRow[],
                rowCount: 1,
                command: "SELECT",
              };
            }
            if (sql.includes("test.proposal_lines")) {
              throw rootErr;
            }
            return { rows: [] as TRow[], rowCount: 0, command: "SELECT" };
          },
          release() {},
        };
      },
      async query<TRow = Record<string, unknown>>() {
        return { rows: [] as TRow[], rowCount: 0, command: "SELECT" };
      },
      async close() {},
    };

    const poisonTr = transition(builderGraph, "test.poison_read_projection")
      .scopes("tenant")
      .input(proposalIdSchema)
      .output(outputShape({ ok: codecs.boolean }))
      .locked({
        locks: () => [],
        loadState: async ({ input, read }) => {
          try {
            await read.readProjection(proposalLinesProjection, { proposalId: input.proposalId });
          } catch {
            try {
              await read.query("SELECT 1");
            } catch (err) {
              secondaryErr = err;
            }
          }
          return { ok: true };
        },
        decide: () => ({
          kind: "apply",
          effects: [],
          buildValue: () => ({ ok: true }),
        }),
      });

    await expect(
      apply(poisonDriver, poisonTr, asTenant(TENANT_ID, USER_ID), { proposalId: PROPOSAL_ID }),
    ).rejects.toBe(rootErr);
    expect(
      isPgCanonInvariantError(secondaryErr) && secondaryErr.code === "PGCANON_POISONED_TRANSACTION",
    ).toBe(true);
  });
});

describe("transition(graph, name) fluent builder — live PostgreSQL 18.7", () => {
  let clone: ClonedDatabaseHandle | undefined;
  let web: PgDriver | undefined;
  let migrator: PgDriver | undefined;

  afterEach(async () => {
    await Promise.allSettled([web?.close(), migrator?.close()]);
    web = undefined;
    migrator = undefined;
    if (clone !== undefined) {
      await clone.drop();
      clone = undefined;
    }
  });

  it("executes .definer(), .sql(), .locked() with readProjection (lateral & batched), evaluateCan, preview(), and typed effects end-to-end", async () => {
    const cfg = inject("pgTestConfig");
    clone = await cloneTemplateDatabase(
      {
        adminUrl: cfg.adminUrl,
        templateName: cfg.templateName,
        connectRoles: ["migrator", "app_web", "app_worker"],
      },
      `pgc_tbuilder_${process.pid}_${Date.now() % 1_000_000}`,
    );
    web = createPgDriver({
      connectionString: clone.urlFor("app_web", "pgcanon_app_web"),
      max: 4,
    });
    migrator = createPgDriver({
      connectionString: clone.urlFor("migrator", "pgcanon_migrator"),
      max: 2,
    });

    await migrator.query(
      "INSERT INTO public.users (id, email, name) VALUES ($1::uuid, $2::text, $3::text)",
      [USER_ID, "builder@example.com", "Builder"],
    );

    // 1. .definer() creates tenant + owner, maps duplicate PK constraint without `as const`
    const createTenantTr = transition(builderGraph, "tb.create_tenant")
      .scopes("user")
      .touchesTables("tenants", "tenant_members")
      .input<{ readonly name: string; readonly tenantId: string }>()
      .output(
        outputShape({
          tenantId: codecs.uuid,
          name: codecs.text,
          ownerCount: codecs.integer,
        }),
      )
      .onConstraint({ tenants_pkey: "DuplicateTenant" })
      .definer({
        functionName: "app.create_tenant",
        argTypes: ["text", "uuid"],
        args: ({ input }) => [input.name, input.tenantId],
        selectColumns: [
          { sqlExpr: "tenant_id::text", alias: "tenantId" },
          { sqlExpr: "name", alias: "name" },
          { sqlExpr: "owner_count::text", alias: "ownerCount" },
        ],
      });

    const created = await apply(web, createTenantTr, asUser(USER_ID), {
      name: "Fluent Corp",
      tenantId: TENANT_ID,
    });
    expect(created.status).toBe("applied");
    if (created.status !== "applied") return;
    expect(created.value).toEqual({
      tenantId: TENANT_ID,
      name: "Fluent Corp",
      ownerCount: 1,
    });

    const dup = await apply(web, createTenantTr, asUser(USER_ID), {
      name: "Dup Corp",
      tenantId: TENANT_ID,
    });
    expect(dup.status).toBe("rejected");
    if (dup.status === "rejected") {
      expect(dup.reason).toEqual({
        kind: "ConstraintViolation",
        code: "DuplicateTenant",
        constraint: "tenants_pkey",
      });
    }

    // 2. .sql() inserts proposal + bulkInsert lines via typed `effects` (same tx!)
    const seedProposalTr = transition(builderGraph, "tb.seed_proposal")
      .scopes("tenant")
      .requiredRoles("owner")
      .touchesTables("proposals", "proposal_lines")
      .input<{ readonly proposalId: string; readonly title: string }>()
      .output(
        outputShape({
          proposalId: codecs.uuid,
          lineCount: codecs.integer,
        }),
      )
      .sql({
        execute: async ({ input, runtime, effects, runEffect }) => {
          await runEffect(
            effects.insert("proposals", {
              id: input.proposalId,
              customer_code: "CUST-TB",
              title: input.title,
              total_minor: 3_000n,
              created_by: runtime.userId ?? "",
            }),
          );
          await runEffect(
            effects.bulkInsert(
              "proposal_lines",
              [
                "id",
                "proposal_id",
                "position",
                "description",
                "qty_fixed4",
                "unit_price_minor",
                "line_total_minor",
              ],
              [
                {
                  id: LINE_ID_1,
                  proposal_id: input.proposalId,
                  position: 1,
                  description: "First",
                  qty_fixed4: 10_000n,
                  unit_price_minor: 1_000n,
                  line_total_minor: 1_000n,
                },
                {
                  id: LINE_ID_2,
                  proposal_id: input.proposalId,
                  position: 2,
                  description: "Second",
                  qty_fixed4: 10_000n,
                  unit_price_minor: 2_000n,
                  line_total_minor: 2_000n,
                },
              ],
            ),
          );
          return { kind: "applied", value: { proposalId: input.proposalId, lineCount: 2 } };
        },
      });

    const seededProp = await apply(web, seedProposalTr, asTenant(TENANT_ID, USER_ID), {
      proposalId: PROPOSAL_ID,
      title: "Original Title",
    });
    expect(seededProp.status).toBe("applied");

    // 3. .locked() with read.readProjection (`lateral` + `batched` under SERIALIZABLE), evaluateCan, preview(), and apply()
    const renameProposalTr = (
      strategy: "lateral" | "batched",
      isolation: "READ COMMITTED" | "SERIALIZABLE" = strategy === "batched"
        ? "SERIALIZABLE"
        : "READ COMMITTED",
      canStrategy: "lateral" | "batched" = "lateral",
    ) =>
      transition(builderGraph, `tb.rename_${strategy}`)
        .scopes("tenant")
        .requiredRoles("owner")
        .isolation(isolation)
        .touchesTables("proposals", "outbox_messages")
        .input<{ readonly proposalId: string; readonly nextTitle: string }>()
        .guards<"emptyTitle">()
        .output(
          outputShape({
            proposalId: codecs.uuid,
            previousTitle: codecs.text,
            nextTitle: codecs.text,
            lineCount: codecs.integer,
            version: codecs.integer,
          }),
        )
        .evaluateCan(async ({ read, target }) => {
          if (target.proposalId === undefined) {
            return { allowed: false, reason: { kind: "NotFound" } };
          }
          const proj = await read.readProjection(
            proposalWithLinesProjection,
            { proposalId: target.proposalId },
            { strategy: canStrategy },
          );
          if (proj === null) {
            return { allowed: false, reason: { kind: "NotFound" } };
          }
          if (target.nextTitle !== undefined && target.nextTitle.trim() === "") {
            return { allowed: false, reason: { kind: "GuardFailed", guard: "emptyTitle" } };
          }
          return { allowed: true, detail: { lineCount: proj.lines.length } };
        })
        .locked({
          locks: ({ input }) => [
            {
              kind: "scopeLock",
              table: "proposals",
              where: { id: input.proposalId },
              strength: "FOR NO KEY UPDATE",
              assertExactlyOne: false,
            },
          ],
          loadState: async ({ input, read }) => {
            return await read.readProjection(
              proposalWithLinesProjection,
              { proposalId: input.proposalId },
              { strategy },
            );
          },
          decide: ({ state, input, effects }) => {
            if (input.nextTitle.trim() === "") {
              return { kind: "guardFailed", guard: "emptyTitle" };
            }
            return {
              kind: "apply",
              effects: [
                effects.update(
                  "proposals",
                  { title: input.nextTitle, version: state.version + 1 },
                  { id: state.id },
                  {
                    setExprs: { updated_at: expr.now() },
                    expectedVersion: { column: "version", value: state.version },
                  },
                ),
                effects.insert("outbox_messages", {
                  topic: "proposal.renamed",
                  payload_json: { proposalId: state.id, nextTitle: input.nextTitle },
                }),
              ],
              buildValue: () => ({
                proposalId: state.id,
                previousTitle: state.title,
                nextTitle: input.nextTitle,
                lineCount: state.lines.length,
                version: state.version + 1,
              }),
            };
          },
        });

    const scope = asTenant(TENANT_ID, USER_ID);
    const latTr = renameProposalTr("lateral");
    const batTr = renameProposalTr("batched");

    // can() + canApply() via readProjection
    const canOk = await can(web, latTr, scope, { proposalId: PROPOSAL_ID, nextTitle: "New" });
    expect(canOk.status).toBe("ok");
    if (canOk.status === "ok") {
      expect(canOk.value).toEqual({ allowed: true, detail: { lineCount: 2 } });
    }
    expect(canOk.metrics.bodyRoundTrips).toBe(1);

    const canBad = await canApply(web, batTr, scope, { proposalId: PROPOSAL_ID, nextTitle: "   " });
    expect(canBad.allowed).toBe(false);
    expect(canBad.reasons).toEqual([{ kind: "GuardFailed", guard: "emptyTitle" }]);
    expect(canBad.metrics.bodyRoundTrips).toBe(1);

    // Negative controls: strategy: "batched" inside READ COMMITTED transition or can() fails closed!
    const webDriver = web;
    const rcBatchedTr = renameProposalTr("batched", "READ COMMITTED", "batched");
    await expectAsyncInvariantCode(
      () => apply(webDriver, rcBatchedTr, scope, { proposalId: PROPOSAL_ID, nextTitle: "Blocked" }),
      "PGCANON_BATCHED_REQUIRES_SNAPSHOT",
    );
    await expectAsyncInvariantCode(
      () =>
        canApply(webDriver, rcBatchedTr, scope, { proposalId: PROPOSAL_ID, nextTitle: "Blocked" }),
      "PGCANON_BATCHED_REQUIRES_SNAPSHOT",
    );

    // preview() runs exact body & rolls back
    const latTraces: SqlTraceEvent[] = [];
    const prevRes = await preview(
      web,
      latTr,
      scope,
      { proposalId: PROPOSAL_ID, nextTitle: "Previewed" },
      { onTrace: (ev) => latTraces.push(ev) },
    );
    expect(prevRes.status).toBe("previewed");
    if (prevRes.status === "previewed") {
      expect(prevRes.value).toEqual({
        proposalId: PROPOSAL_ID,
        previousTitle: "Original Title",
        nextTitle: "Previewed",
        lineCount: 2,
        version: 2,
      });
    }
    // 1 lock + 1 lateral readProjection + 1 update + 1 sink insert = 4 body round-trips!
    expect(prevRes.metrics.bodyRoundTrips).toBe(4);
    expect(latTraces.filter((t) => /\b(BEGIN|COMMIT)\b/i.test(t.sql))).toHaveLength(0);

    // Confirm preview rolled back cleanly
    const afterPreview = await migrator.query<{ readonly title: string }>(
      "SELECT title FROM public.proposals WHERE id = $1::uuid",
      [PROPOSAL_ID],
    );
    expect(afterPreview.rows[0]?.title).toBe("Original Title");

    // apply() with batched readProjection commits update + sink outbox row
    const batTraces: SqlTraceEvent[] = [];
    const applied = await apply(
      web,
      batTr,
      scope,
      { proposalId: PROPOSAL_ID, nextTitle: "Committed Title" },
      { onTrace: (ev) => batTraces.push(ev) },
    );
    expect(applied.status).toBe("applied");
    if (applied.status === "applied") {
      expect(applied.value).toEqual({
        proposalId: PROPOSAL_ID,
        previousTitle: "Original Title",
        nextTitle: "Committed Title",
        lineCount: 2,
        version: 2,
      });
    }
    // 1 lock + 2 batched readProjection (root + lines) + 1 update + 1 sink insert = 5 body round-trips!
    expect(applied.metrics.bodyRoundTrips).toBe(5);
    expect(batTraces.filter((t) => t.label.includes(".batched."))).toHaveLength(2);

    const outbox = await migrator.query<{ readonly topic: string }>(
      "SELECT topic FROM public.outbox_messages WHERE tenant_id = $1::uuid",
      [TENANT_ID],
    );
    expect(outbox.rows.map((r) => r.topic)).toEqual(["proposal.renamed"]);
  });
});
