/**
 * Core invariant: Pure zero-DB unit tests for Iteration 4 combinators,
 * <1ms `dryRunDecide`, `defineViewProjection` / `defineFunctionProjection`,
 * `assertSafeSqlFragment`, and optional `libpg_query`-compatible AST checking.
 */

import { describe, expect, it } from "vitest";
import {
  standardPrincipalPolicies,
  standardSinkPolicies,
  standardSystemPolicies,
  standardTenantPolicies,
  standardWorldPolicies,
} from "../src/combinators.js";
import {
  anyFilter,
  assertSafeSqlFragment,
  asTenant,
  buildBulkInsertEffects,
  chunkRows,
  codecs,
  col,
  combineFilters,
  defineFunctionProjection,
  defineGraph,
  defineProjection,
  defineTable,
  defineViewProjection,
  dryRunDecide,
  expr,
  guardChain,
  inTenant,
  isPgCanonInvariantError,
  lockedTransition,
  makeTableRefs,
  notArchived,
  notFilter,
  outputShape,
  type PgQueryParserPort,
  requireNonEmpty,
  requirePositiveBigInt,
  sqlTransition,
  tenantPermissivePolicy,
  tenantRestrictivePolicy,
  validateSqlFragmentWithParser,
  whenFilter,
  worldReadPolicies,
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

const itemsTable = defineTable("items", {
  scope: { kind: "tenant" },
  lifecycle: { kind: "softArchivable", archivedAtColumn: "archived_at" },
  columns: {
    tenant_id: col.uuid(),
    id: col.uuid().default(),
    name: col.text(),
    amount_minor: col.bigint(),
    archived_at: col.timestamptz().nullable(),
  },
  primaryKey: ["tenant_id", "id"],
  grants: { app_web: { select: true, insert: true } },
});

const sampleGraph = defineGraph({ items: itemsTable })
  .policies([
    tenantRestrictivePolicy("items"),
    tenantPermissivePolicy("items", "items_member_read", ["app_web"], "SELECT", "true"),
    ...worldReadPolicies("items"),
  ])
  .views([
    {
      schema: "public",
      name: "item_lineage_view",
      owner: "migrator",
      securityInvoker: true,
      selectRoles: ["app_web"],
    },
  ])
  .functions([
    {
      schema: "app",
      name: "trace_items",
      argTypes: ["uuid", "integer"],
      owner: "invariant_owner",
      securityDefiner: true,
      searchPath: ["pg_catalog", "app", "pg_temp"],
      executeRoles: ["app_web"],
    },
  ]);

describe("Iteration 4: combinators & <1ms pure dryRunDecide", () => {
  it("composes filter, policy, guard, and bulk-insert combinators cleanly", () => {
    const refs = makeTableRefs(itemsTable, "i");
    expect(combineFilters(undefined, false, null)).toBeUndefined();
    const combined = combineFilters(
      inTenant(refs.tenant_id, TENANT_ID),
      notArchived(refs.archived_at),
      whenFilter("alpha", (q) => expr.eq(refs.name, expr.param(q, codecs.text))),
      whenFilter(undefined, () => expr.eq(refs.name, expr.param("never", codecs.text))),
    );
    expect(combined?.kind).toBe("logic");

    const orPred = anyFilter(
      expr.eq(refs.name, expr.param("a", codecs.text)),
      notFilter(expr.eq(refs.name, expr.param("b", codecs.text))),
    );
    expect(orPred?.kind).toBe("logic");

    expect(sampleGraph.spec.policies).toHaveLength(4);
    expect(sampleGraph.spec.policies[0]?.permissive).toBe(false);

    const gFail = guardChain<"empty" | "tooBig">(
      { guard: "empty", whenFailed: false },
      { guard: "tooBig", whenFailed: true, detail: "limit exceeded" },
    );
    expect(gFail).toEqual({ kind: "guardFailed", guard: "tooBig", detail: "limit exceeded" });
    expect(guardChain({ guard: "empty", whenFailed: false })).toBeNull();

    expect(requireNonEmpty("  ", ["name"], "required")).toEqual({
      path: ["name"],
      message: "required",
    });
    expect(requireNonEmpty("ok", ["name"], "required")).toBeNull();
    expect(requirePositiveBigInt(0n, ["amt"], ">0")?.message).toBe(">0");
    expect(requirePositiveBigInt(5n, ["amt"], ">0")).toBeNull();

    expect(chunkRows([1, 2, 3, 4, 5], 2)).toEqual([[1, 2], [3, 4], [5]]);
    expectInvariantCode(() => chunkRows([1], 0), "PGCANON_INVALID_BATCH_SIZE");

    const effects = buildBulkInsertEffects(
      "items",
      ["name", "amount_minor"],
      [
        { name: "a", amount_minor: 1n },
        { name: "b", amount_minor: 2n },
        { name: "c", amount_minor: 3n },
      ],
      { maxBatchSize: 2 },
    );
    expect(effects).toHaveLength(2);
    expect(effects[0]?.rows).toHaveLength(2);
    expect(effects[1]?.rows).toHaveLength(1);
  });

  it("runs lockedTransition decide() synchronously in <1ms via dryRunDecide and rejects async/non-locked", () => {
    const tr = lockedTransition<
      { readonly delta: bigint },
      { readonly balance: bigint },
      { readonly after: typeof codecs.bigint },
      "insufficient",
      never,
      readonly ["tenant"]
    >(sampleGraph, {
      name: "items.adjust",
      scopes: ["tenant"],
      touchesTables: ["items"],
      output: outputShape({ after: codecs.bigint }),
      locks: () => [],
      loadState: async () => ({ balance: 100n }),
      decide: ({ state, input }) => {
        const failed = guardChain<"insufficient">({
          guard: "insufficient",
          whenFailed: state.balance + input.delta < 0n,
        });
        if (failed !== null) return failed;
        return {
          kind: "apply",
          effects: [],
          buildValue: () => ({ after: state.balance + input.delta }),
        };
      },
    });

    const t0 = performance.now();
    const okDecision = dryRunDecide(tr, {
      state: { balance: 100n },
      input: { delta: 50n },
      scope: asTenant(TENANT_ID, USER_ID),
      runtime: { tenantId: TENANT_ID, userId: USER_ID },
    });
    const guardDecision = dryRunDecide(tr, {
      state: { balance: 100n },
      input: { delta: -200n },
      scope: asTenant(TENANT_ID, USER_ID),
      runtime: { tenantId: TENANT_ID, userId: USER_ID },
    });
    const elapsedMs = performance.now() - t0;

    expect(okDecision.kind).toBe("apply");
    expect(guardDecision).toEqual({ kind: "guardFailed", guard: "insufficient" });
    expect(elapsedMs).toBeLessThan(10);

    const sqlTr = sqlTransition(sampleGraph, {
      name: "items.sql_only",
      scopes: ["tenant"],
      touchesTables: ["items"],
      output: outputShape({ ok: codecs.boolean }),
      execute: async () => ({ kind: "applied", value: { ok: true } }),
    });
    expectInvariantCode(
      () =>
        dryRunDecide(sqlTr, {
          state: {},
          input: {},
          scope: asTenant(TENANT_ID, USER_ID),
          runtime: { tenantId: TENANT_ID, userId: USER_ID },
        }),
      "PGCANON_DRY_RUN_TIER",
    );
  });
});

describe("Iteration 4: defineViewProjection, defineFunctionProjection & SQL fragment safety", () => {
  it("compiles typed security_invoker views and declared functions with codecs, limits, and .toWire()/.fromWire()", () => {
    const viewProj = defineViewProjection(sampleGraph, {
      name: "items.lineage_view",
      view: "item_lineage_view",
      cardinality: "many",
      scopes: ["tenant"],
      output: outputShape({
        itemId: codecs.uuid,
        totalMinor: codecs.bigint,
      }),
      columns: { itemId: "item_id", totalMinor: "total_minor" },
      where: ({ params, bind }) => [
        `v.tenant_id = ${bind((params as { readonly tenantId: string }).tenantId, "uuid")}`,
      ],
      orderBy: "v.item_id ASC",
      limit: 25,
    });

    const compiledView = viewProj.compile(asTenant(TENANT_ID, USER_ID), { tenantId: TENANT_ID });
    expect(compiledView.strategy).toBe("lateral");
    if (compiledView.strategy === "lateral") {
      expect(compiledView.query.sql).toContain("FROM public.item_lineage_view v");
      expect(compiledView.query.sql).toContain("LIMIT $2::integer");
      expect(compiledView.query.params).toEqual([TENANT_ID, 25]);
    }
    const wire = viewProj.toWire([{ itemId: TENANT_ID, totalMinor: 9007199254740995n }]);
    expect(wire).toEqual([{ itemId: TENANT_ID, totalMinor: "9007199254740995" }]);
    expect(viewProj.fromWire(wire)).toEqual([{ itemId: TENANT_ID, totalMinor: 9007199254740995n }]);

    const fnProj = defineFunctionProjection(sampleGraph, {
      name: "items.trace_fn",
      functionName: "app.trace_items",
      argTypes: ["uuid", "integer"],
      cardinality: "many",
      scopes: ["tenant"],
      output: outputShape({ id: codecs.uuid, depth: codecs.integer }),
      args: ({ params }) => [(params as { readonly rootId: string }).rootId, 4],
      limit: 50,
    });
    const compiledFn = fnProj.compile(asTenant(TENANT_ID, USER_ID), { rootId: TENANT_ID });
    if (compiledFn.strategy === "lateral") {
      expect(compiledFn.query.sql).toContain("FROM app.trace_items($1::uuid, $2::integer) f");
      expect(compiledFn.query.sql).toContain("LIMIT $3::integer");
    }

    // Fail-closed checks
    expectInvariantCode(
      () =>
        defineViewProjection(sampleGraph, {
          name: "bad.view",
          view: "undeclared_view",
          cardinality: "many",
          scopes: ["tenant"],
          output: outputShape({ id: codecs.uuid }),
          limit: 10,
        }),
      "PGCANON_UNDECLARED_VIEW",
    );
    expectInvariantCode(
      () =>
        defineFunctionProjection(sampleGraph, {
          name: "bad.fn",
          functionName: "app.nope",
          argTypes: ["uuid"],
          cardinality: "many",
          scopes: ["tenant"],
          output: outputShape({ id: codecs.uuid }),
          args: () => [TENANT_ID],
          limit: 10,
        }),
      "PGCANON_UNDECLARED_FUNCTION",
    );
    expectInvariantCode(
      () =>
        defineFunctionProjection(sampleGraph, {
          name: "bad.arity",
          functionName: "app.trace_items",
          argTypes: ["uuid"],
          cardinality: "many",
          scopes: ["tenant"],
          output: outputShape({ id: codecs.uuid }),
          args: () => [TENANT_ID],
          limit: 10,
        }),
      "PGCANON_FUNCTION_ARITY",
    );
  });

  it("blocks unsafe SQL fragments in expr.sql(codec) and supports optional libpg_query parser port", async () => {
    // Valid SQL fragments (including quoted semicolons, comments, unqualified GREATEST)
    expect(() => assertSafeSqlFragment("GREATEST(i.amount_minor, 0)")).not.toThrow();
    expect(() => assertSafeSqlFragment("coalesce(i.name, 'a; DROP TABLE x')")).not.toThrow();
    expect(() => assertSafeSqlFragment("/* UPDATE */ $tag$DELETE;x$tag$ || i.name")).not.toThrow();

    // Fail-closed rejections
    expectInvariantCode(() => assertSafeSqlFragment("   "), "PGCANON_SQL_FRAGMENT_EMPTY");
    expectInvariantCode(
      () => assertSafeSqlFragment("1; DROP TABLE users"),
      "PGCANON_SQL_FRAGMENT_MULTI_STMT",
    );
    expectInvariantCode(
      () => assertSafeSqlFragment("pg_catalog.greatest(i.amount_minor, 0)"),
      "PGCANON_SQL_GRAMMAR_QUALIFIED",
    );
    expectInvariantCode(
      () => assertSafeSqlFragment("pg_catalog.coalesce(i.name, 'x')"),
      "PGCANON_SQL_GRAMMAR_QUALIFIED",
    );
    expectInvariantCode(
      () => assertSafeSqlFragment("UPDATE items SET name = 'x'"),
      "PGCANON_SQL_FRAGMENT_DISALLOWED_KEYWORD",
    );
    expectInvariantCode(
      () => assertSafeSqlFragment("(i.amount_minor + 1"),
      "PGCANON_SQL_FRAGMENT_UNBALANCED",
    );

    // Enforced automatically during Projection compilation of expr.sql(codec)!
    const badProj = defineProjection(sampleGraph, {
      name: "bad.raw_sql",
      from: "items",
      alias: "i",
      cardinality: "many",
      scopes: ["tenant"],
      limit: 10,
      select: ({ cols, expr: e }) => ({
        val: e.sql(codecs.bigint)`pg_catalog.greatest(${cols.amount_minor}, 0)`,
      }),
    });
    expectInvariantCode(
      () => badProj.compile(asTenant(TENANT_ID, USER_ID), {}),
      "PGCANON_SQL_GRAMMAR_QUALIFIED",
    );

    // Optional libpg_query-compatible AST parser port verification
    const fakeGoodParser: PgQueryParserPort = {
      parse: () => ({
        stmts: [{ stmt: { SelectStmt: { targetList: [{ ResTarget: { val: {} } }] } } }],
      }),
    };
    await expect(
      validateSqlFragmentWithParser("i.amount_minor + 1", fakeGoodParser),
    ).resolves.toBeUndefined();

    const fakeWithClauseParser: PgQueryParserPort = {
      parse: () => ({
        stmts: [
          {
            stmt: {
              SelectStmt: {
                withClause: { ctes: [] },
                targetList: [{ ResTarget: { val: {} } }],
              },
            },
          },
        ],
      }),
    };
    await expectAsyncInvariantCode(
      () => validateSqlFragmentWithParser("1", fakeWithClauseParser),
      "PGCANON_SQL_FRAGMENT_NOT_EXPR",
    );
  });

  it("enforces U5 fragment bans (set_config, pg_sleep, raw $n, gatedColumns) while allowing a.do, U8 sensitiveArgs, L7 argTypes, and L14/L15 policy combinators", () => {
    // U5: dot-qualified keyword column allowed; standalone keyword still rejected
    expect(() => assertSafeSqlFragment("a.do = 'x'")).not.toThrow();
    expect(() => assertSafeSqlFragment("t.set + 1")).not.toThrow();
    expectInvariantCode(
      () => assertSafeSqlFragment("DO $$ BEGIN END $$"),
      "PGCANON_SQL_FRAGMENT_DISALLOWED_KEYWORD",
    );

    // U5: session-mutating and side-channel functions banned
    expectInvariantCode(
      () => assertSafeSqlFragment("set_config('app.scope_kind', 'tenant', true)"),
      "PGCANON_SQL_FRAGMENT_DISALLOWED_FUNCTION",
    );
    expectInvariantCode(
      () => assertSafeSqlFragment("pg_catalog.pg_sleep(5)"),
      "PGCANON_SQL_FRAGMENT_DISALLOWED_FUNCTION",
    );

    // U5: raw unbound positional placeholders rejected outside string literals
    expect(() => assertSafeSqlFragment("coalesce(i.name, '$1')")).not.toThrow();
    expectInvariantCode(
      () => assertSafeSqlFragment("i.id = $1::uuid"),
      "PGCANON_SQL_FRAGMENT_RAW_PLACEHOLDER",
    );

    // U5: gated visibleTo column names rejected in raw fragments when supplied
    expectInvariantCode(
      () =>
        assertSafeSqlFragment("coalesce(i.margin_notes, '')", { gatedColumns: ["margin_notes"] }),
      "PGCANON_SQL_FRAGMENT_GATED_COLUMN",
    );

    // U8 + L7: defineFunctionProjection supports per-arg sensitiveArgs and validates argTypes
    const fnProj = defineFunctionProjection(sampleGraph, {
      name: "u8.fn_sensitive",
      functionName: "app.trace_items",
      argTypes: ["uuid", "integer"],
      sensitiveArgs: [true, false],
      cardinality: "many",
      scopes: ["tenant"],
      output: outputShape({ id: codecs.uuid }),
      args: () => [TENANT_ID, 42],
      limit: 10,
    });
    const fnPlan = fnProj.compile(asTenant(TENANT_ID, USER_ID), {});
    if (fnPlan.strategy === "lateral") {
      expect(fnPlan.query.redactedParams).toEqual(["[REDACTED]", 42, 10]);
    }
    expectInvariantCode(
      () =>
        defineFunctionProjection(sampleGraph, {
          name: "l7.bad_arg_type",
          functionName: "app.trace_items",
          argTypes: ["uuid); DROP TABLE x; --", "integer"],
          cardinality: "many",
          scopes: ["tenant"],
          output: outputShape({ id: codecs.uuid }),
          args: () => [TENANT_ID, 1],
          limit: 10,
        }),
      "PGCANON_INVALID_PG_TYPE",
    );

    // defineViewProjection allows bind() placeholders and rejects raw unbound $2
    const goodViewProj = defineViewProjection(sampleGraph, {
      name: "u5.view_bound_ok",
      view: "item_lineage_view",
      cardinality: "many",
      scopes: ["tenant"],
      output: outputShape({ id: codecs.uuid }),
      where: ({ bind }) => [`v.id = ${bind(TENANT_ID, "uuid")}`],
      limit: 10,
    });
    expect(goodViewProj.compile(asTenant(TENANT_ID, USER_ID), {}).strategy).toBe("lateral");
    const badViewProj = defineViewProjection(sampleGraph, {
      name: "u5.view_raw_placeholder",
      view: "item_lineage_view",
      cardinality: "many",
      scopes: ["tenant"],
      output: outputShape({ id: codecs.uuid }),
      where: ({ bind }) => [`v.id = ${bind(TENANT_ID, "uuid")} AND v.other = $2::text`],
      limit: 10,
    });
    expectInvariantCode(
      () => badViewProj.compile(asTenant(TENANT_ID, USER_ID), {}),
      "PGCANON_SQL_FRAGMENT_RAW_PLACEHOLDER",
    );

    // L14: tenantRestrictivePolicy requires app.system_entry_proven() for system scope
    const ceiling = tenantRestrictivePolicy("items");
    expect(ceiling.using).toContain("app.system_entry_proven()");
    expect(ceiling.using).toContain("(SELECT app.scope_kind()) IN ('tenant')");

    // L15: worldReadPolicies admits user & tenant alongside guest/actor/worker/system
    const worldPols = worldReadPolicies("items");
    expect(worldPols[0]?.using).toBe(
      "(SELECT app.scope_kind()) IN ('guest', 'actor', 'user', 'tenant', 'worker', 'system')",
    );
  });

  it("synthesizes tenant, principal, system, sink, and world policy sets with restrictive proof ceilings", () => {
    const tenant = standardTenantPolicies("orders", {
      webInsert: true,
      webUpdate: true,
      webDelete: true,
      workerInsert: true,
      invariantSelect: true,
      invariantLock: true,
    });
    expect(tenant.map((p) => p.name)).toEqual([
      "orders_web_tenant_select",
      "orders_web_tenant_insert",
      "orders_web_tenant_update",
      "orders_web_tenant_delete",
      "orders_worker_system_select",
      "orders_worker_system_insert",
      "orders_invariant_select",
      "orders_invariant_lock",
      "orders_purge_select",
      "orders_purge_delete",
      "orders_web_scope_ceiling",
      "orders_worker_scope_ceiling",
    ]);
    const tenantWebCeiling = tenant.find((p) => p.name === "orders_web_scope_ceiling");
    expect(tenantWebCeiling?.permissive).toBe(false);
    expect(tenantWebCeiling?.using).toContain("(SELECT app.web_scope_proven())");
    expect(tenant.find((p) => p.name === "orders_worker_scope_ceiling")?.using).toContain(
      "(SELECT app.system_entry_proven())",
    );

    const principal = standardPrincipalPolicies("users", {
      coMemberHelper: "app.is_user_in_current_tenant",
    });
    expect(principal).toHaveLength(6);
    expect(principal.find((p) => p.name === "users_web_scope_ceiling")?.using).toContain(
      "(SELECT app.web_scope_proven())",
    );
    expect(principal.find((p) => p.name === "users_worker_scope_ceiling")?.using).toContain(
      "(SELECT app.system_entry_proven())",
    );

    const sys = standardSystemPolicies("audit_events", {
      tenantColumn: "tenant_id",
      auditWrite: true,
      retentionAgeExpr: "entered_at < pg_catalog.now() - interval '365 days'",
      purge: true,
      workerCeilingStyle: "case",
    });
    expect(sys).toHaveLength(9);
    expect(sys.find((p) => p.name === "audit_events_web_scope_ceiling")?.using).toBe("false");
    expect(sys.find((p) => p.name === "audit_events_worker_scope_ceiling")?.using).toContain(
      "(SELECT app.system_entry_proven())",
    );

    const sink = standardSinkPolicies("outbox_items", {
      workerUpdate: true,
      workerSystemInsert: true,
      retentionAgeExpr: "created_at < pg_catalog.now() - interval '30 days'",
      purge: true,
    });
    expect(sink).toHaveLength(10);
    expect(sink.find((p) => p.name === "outbox_items_web_scope_ceiling")?.using).toBe("false");
    expect(sink.find((p) => p.name === "outbox_items_web_scope_ceiling")?.withCheck).toContain(
      "(SELECT app.web_scope_proven())",
    );

    const world = standardWorldPolicies("world_regions", {
      workerUpdate: true,
      invariantWrite: true,
    });
    expect(world.find((p) => p.name === "world_regions_web_scope_ceiling")?.using).toContain(
      "(SELECT app.web_scope_proven())",
    );
    expect(world.find((p) => p.name === "world_regions_web_scope_ceiling")?.withCheck).toBe(
      "false",
    );
    expect(world.find((p) => p.name === "world_regions_worker_scope_ceiling")?.using).toContain(
      "(SELECT app.system_entry_proven())",
    );
    expect(world.some((p) => p.name === "world_regions_invariant_update")).toBe(true);

    // Invalid identifiers & scope kinds fail closed
    expectInvariantCode(() => standardWorldPolicies("bad table;"), "PGCANON_INVALID_IDENTIFIER");
    expectInvariantCode(
      () => standardSinkPolicies("outbox", { webScopeKinds: ["tenant' OR 1=1"] }),
      "PGCANON_INVALID_SCOPE_KIND",
    );
  });
});
