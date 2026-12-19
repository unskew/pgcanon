/**
 * Core invariant: Pure zero-DB unit tests for the Iteration 2 `Projection`
 * compiler — golden `.sql` snapshots (`lateral`, `batched`, >50-field
 * `to_json(subselect)`, `INNER JOIN` vs `LEFT JOIN`), canonical codecs &
 * `.toWire()`/`.fromWire()`, mixed-direction/nullable keyset expansion,
 * static `expectTypeOf` + runtime AST `visibleTo` leak bans, `COLLATE "C"`
 * text-only checks, `undefined` param bans, 63-byte alias checks, and `40001`
 * read-retry behavior.
 */

import { describe, expect, expectTypeOf, it } from "vitest";
import {
  asActor,
  asGuest,
  asShareToken,
  asSystem,
  asTenant,
  asUser,
  codecs,
  col,
  defineGraph,
  defineProjection,
  defineTable,
  expr,
  formatJsonObject,
  isPgCanonInvariantError,
  type PgConnection,
  type PgDriver,
  type PgLeasedConnection,
  run,
} from "../src/index.js";

function expectInvariantCode(fn: () => unknown, code: string): void {
  try {
    fn();
    expect.unreachable(`Expected PgCanonInvariantError(${code})`);
  } catch (err) {
    expect(isPgCanonInvariantError(err) && err.code === code, `Got: ${String(err)}`).toBe(true);
  }
}

const sampleGraph = defineGraph({
  users: defineTable("users", {
    scope: { kind: "principal", userKey: "id" },
    lifecycle: { kind: "mutable" },
    columns: { id: col.uuid().default(), email: col.text() },
    primaryKey: ["id"],
    grants: { app_web: { select: true } },
  }),
  tenants: defineTable("tenants", {
    scope: { kind: "tenant", tenantKey: "id", memberUserBridge: true },
    lifecycle: { kind: "mutable" },
    columns: { id: col.uuid().default(), name: col.text() },
    primaryKey: ["id"],
    grants: { app_web: { select: true } },
  }),
  accounts: defineTable("accounts", {
    scope: { kind: "tenant" },
    lifecycle: { kind: "softArchivable", archivedAtColumn: "archived_at" },
    columns: {
      tenant_id: col.uuid(),
      id: col.uuid().default(),
      code: col.text(),
      archived_at: col.timestamptz().nullable(),
    },
    primaryKey: ["tenant_id", "id"],
    grants: { app_web: { select: true } },
  }),
  proposals: defineTable("proposals", {
    scope: { kind: "tenant", tokenPolicy: "share" },
    lifecycle: { kind: "mutable" },
    columns: {
      tenant_id: col.uuid(),
      id: col.uuid().default(),
      account_id: col.uuid(),
      created_by: col.uuid(),
      title: col.text(),
      total_minor: col.bigint(),
      created_at: col.timestamptz().default(),
    },
    primaryKey: ["tenant_id", "id"],
    grants: { app_web: { select: true } },
  }),
  proposal_lines: defineTable("proposal_lines", {
    scope: { kind: "tenant", tokenPolicy: "share" },
    lifecycle: { kind: "mutable" },
    columns: {
      tenant_id: col.uuid(),
      id: col.uuid().default(),
      proposal_id: col.uuid(),
      position: col.integer(),
      amount_minor: col.bigint(),
      internal_cost_minor: col.bigint().nullable().visibleTo(["tenant:owner", "tenant:member"]),
      secret_note: col.text().nullable().sensitive(),
    },
    primaryKey: ["tenant_id", "id"],
    grants: { app_web: { select: true } },
  }),
  outbox: defineTable("outbox", {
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
      status: col.text(),
      created_at: col.timestamptz().default(),
    },
    primaryKey: ["tenant_id", "id"],
    grants: { app_web: { insert: true }, app_worker: { select: true, update: ["status"] } },
  }),
  webhooks: defineTable("webhooks", {
    scope: { kind: "system" },
    lifecycle: { kind: "mutable" },
    columns: { id: col.uuid().default(), provider: col.text() },
    primaryKey: ["id"],
    grants: { app_worker: { select: true } },
  }),
}).relations({
  proposals: {
    account: {
      kind: "one",
      fromTable: "proposals",
      fromColumns: ["tenant_id", "account_id"],
      toTable: "accounts",
      toColumns: ["tenant_id", "id"],
      innerJoinSafe: true,
    },
    creator: {
      kind: "one",
      fromTable: "proposals",
      fromColumns: ["created_by"],
      toTable: "users",
      toColumns: ["id"],
      innerJoinSafe: false, // tenant -> principal MUST remain LEFT JOIN
    },
    lines: {
      kind: "many",
      fromTable: "proposals",
      fromColumns: ["tenant_id", "id"],
      toTable: "proposal_lines",
      toColumns: ["tenant_id", "proposal_id"],
    },
  },
});

const TENANT_ID = "01960000-0000-7000-8000-000000000010";
const USER_ID = "01960000-0000-7000-8000-000000000001";

describe("Iteration 2 — Pure Projection Compiler, Golden SQL & Fail-Closed AST", () => {
  it("emits golden lateral CTE + LATERAL json_agg SQL and batched = ANY SQL with sound INNER vs LEFT joins", () => {
    const listProj = defineProjection(sampleGraph, {
      name: "golden.proposals_list",
      from: "proposals",
      alias: "p",
      cardinality: "many",
      scopes: ["tenant"],
      limit: 20,
      readPolicy: ({ cols }) => expr.isNotNull(cols.title),
      orderBy: ({ cols }) => [expr.desc(cols.created_at), expr.desc(cols.id)],
      select: ({ cols, many }) => ({
        id: cols.id,
        title: cols.title,
        totalMinor: cols.total_minor,
        createdAt: cols.created_at,
        lines: many("lines", {
          table: sampleGraph.tables.proposal_lines,
          alias: "pl",
          orderBy: ({ cols: lc }) => [expr.asc(lc.position)],
          select: ({ cols: lc }) => ({
            id: lc.id,
            amountMinor: lc.amount_minor,
            internalCostMinor: lc.internal_cost_minor,
          }),
        }),
      }),
    });

    const scope = asTenant(TENANT_ID, USER_ID);
    const lateralPlan = listProj.compile(scope, {}, { strategy: "lateral" });
    expect(lateralPlan.strategy).toBe("lateral");
    if (lateralPlan.strategy === "lateral") {
      expect(lateralPlan.query.sql).toBe(
        [
          "/* pgcanon:op=golden.proposals_list */",
          "WITH root_proposals AS (",
          "  SELECT p.tenant_id, p.id, p.account_id, p.created_by, p.title, p.total_minor, p.created_at",
          "  FROM public.proposals p",
          "  WHERE ((p.tenant_id = $1::uuid) AND (p.title IS NOT NULL))",
          "  ORDER BY p.created_at DESC, p.id DESC",
          "  LIMIT $2::int",
          ")",
          "SELECT",
          '  p.id::text AS "id",',
          '  p.title AS "title",',
          '  p.total_minor::text AS "totalMinor",',
          '  app.canonical_instant(p.created_at) AS "createdAt",',
          '  lines_branch.lines_json::text AS "lines"',
          "FROM root_proposals p",
          "LEFT JOIN LATERAL (",
          "  SELECT coalesce(pg_catalog.json_agg(pg_catalog.json_build_object('id', pl.id::text, 'amountMinor', pl.amount_minor::text, 'internalCostMinor', CASE WHEN (SELECT app.actor_role()) = ANY(ARRAY['owner', 'member']::text[]) THEN pl.internal_cost_minor::text ELSE NULL END) ORDER BY pl.position ASC), '[]'::json) AS lines_json",
          "  FROM public.proposal_lines pl",
          "  WHERE pl.tenant_id = p.tenant_id AND pl.proposal_id = p.id AND (pl.tenant_id = $3::uuid)",
          ") lines_branch ON true",
          "ORDER BY p.created_at DESC, p.id DESC",
        ].join("\n"),
      );
      expect(lateralPlan.query.params).toEqual([TENANT_ID, 20, TENANT_ID]);
    }

    // Batched plan compiles root + `= ANY($2::uuid[])` child query!
    const batchedPlan = listProj.compile(scope, {}, { strategy: "batched" });
    expect(batchedPlan.strategy).toBe("batched");
    if (batchedPlan.strategy === "batched") {
      expect(batchedPlan.rootQuery.sql).toContain(
        "/* pgcanon:op=golden.proposals_list.batched.root */",
      );
      expect(batchedPlan.rootQuery.sql).toContain('p.id::text AS "__pgcanon_pk_1"');
      expect(batchedPlan.branches).toHaveLength(1);
      const childQ = batchedPlan.branches[0]?.buildChildQuery([
        { __pgcanon_pk_0: TENANT_ID, __pgcanon_pk_1: "01960000-0000-7000-8000-000000000099" },
      ]);
      expect(childQ?.sql).toContain("pl.proposal_id = ANY($2::uuid[])");
      expect(childQ?.params).toEqual([TENANT_ID, ["01960000-0000-7000-8000-000000000099"]]);
    }

    // Sound INNER JOIN (innerJoinSafe: true) vs LEFT JOIN (innerJoinSafe: false on tenant -> principal)
    // plus softArchivable preserved on `one` joins by default!
    const joinProj = defineProjection(sampleGraph, {
      name: "golden.sound_joins",
      from: "proposals",
      alias: "p",
      cardinality: "one",
      scopes: ["tenant"],
      joins: {
        account: { relation: "account", table: sampleGraph.tables.accounts, alias: "acc" },
        creator: { relation: "creator", table: sampleGraph.tables.users, alias: "u" },
      },
      select: ({ cols, joined }) => ({
        id: cols.id,
        accountCode: joined.account.code,
        creatorEmail: joined.creator.email,
      }),
    });
    const joinPlan = joinProj.compile(scope, {});
    expect(joinPlan.strategy).toBe("lateral");
    if (joinPlan.strategy === "lateral") {
      expect(joinPlan.query.sql).toContain("INNER JOIN public.accounts acc ON");
      expect(joinPlan.query.sql).toContain("LEFT JOIN public.users u ON");
      // Historical archived accounts preserved on `one` join by default:
      expect(joinPlan.query.sql).not.toContain("acc.archived_at IS NULL");
    }
  });

  it("switches to pg_catalog.to_json(subselect) past 50 fields preserving key order", () => {
    const small = Array.from({ length: 50 }, (_, i) => ({ key: `k${i}`, sql: `c${i}` }));
    const wide = Array.from({ length: 55 }, (_, i) => ({ key: `field_${i}`, sql: `t.c_${i}` }));

    expect(formatJsonObject(small)).toMatch(/^pg_catalog\.json_build_object\(/);
    const wideSql = formatJsonObject(wide);
    expect(wideSql).toMatch(/^pg_catalog\.to_json\(\(SELECT pgcanon_row FROM \(SELECT /);
    expect(wideSql).toContain('t.c_0 AS "field_0", t.c_1 AS "field_1"');
    expect(wideSql).toContain('t.c_54 AS "field_54"');
  });

  it("enforces 2-layer visibleTo statically (expectTypeOf) and in compiler AST across SELECT/WHERE/ORDER BY/aggregates", () => {
    // 1. Static TS proof: under scopes: ["share"], visibleTo column collapses to `never`!
    defineProjection(sampleGraph, {
      name: "r2.type_check",
      from: "proposals",
      alias: "p",
      cardinality: "one",
      scopes: ["share"],
      select: ({ cols, many }) => ({
        id: cols.id,
        lines: many("lines", {
          table: sampleGraph.tables.proposal_lines,
          alias: "pl",
          select: ({ cols: lc }) => {
            expectTypeOf(lc.internal_cost_minor).toEqualTypeOf<never>();
            return { id: lc.id };
          },
        }),
      }),
    });

    // 2. Runtime AST proof: forcing internal_cost_minor via cast under share scope throws!
    const badShareSelect = defineProjection(sampleGraph, {
      name: "bad.share_select",
      from: "proposal_lines",
      alias: "pl",
      cardinality: "one",
      scopes: ["share"],
      select: ({ cols }) => ({
        id: cols.id,
        // biome-ignore lint/suspicious/noExplicitAny: adversarial bypass probe
        leaked: (cols as any).internal_cost_minor,
      }),
    });
    expectInvariantCode(
      () => badShareSelect.compile(asShareToken("tok-123"), {}),
      "PGCANON_VISIBLE_TO_FORBIDDEN",
    );

    // 3. WHERE / ORDER BY / SUM on visibleTo column rejected without matching requireRole(...)
    const filterVisible = defineProjection(sampleGraph, {
      name: "visible.filter",
      from: "proposal_lines",
      alias: "pl",
      cardinality: "many",
      scopes: ["tenant"],
      limit: 10,
      where: ({ cols }) => expr.gt(cols.internal_cost_minor, 100n),
      orderBy: ({ cols }) => [expr.desc(cols.internal_cost_minor)],
      select: ({ cols }) => ({
        id: cols.id,
        internalCostMinor: cols.internal_cost_minor,
      }),
    });
    expectInvariantCode(
      () => filterVisible.compile(asTenant(TENANT_ID, USER_ID), {}),
      "PGCANON_VISIBLE_TO_FORBIDDEN",
    );
    expectInvariantCode(
      () => filterVisible.compile(asTenant(TENANT_ID, USER_ID).requireRole("viewer"), {}),
      "PGCANON_VISIBLE_TO_FORBIDDEN",
    );

    // Authorized role (`owner` / `member`) IS allowed to filter & sort while still emitting SQL role mask!
    const okPlan = filterVisible.compile(
      asTenant(TENANT_ID, USER_ID).requireRole("owner", "member"),
      {},
    );
    expect(okPlan.strategy).toBe("lateral");
    if (okPlan.strategy === "lateral") {
      expect(okPlan.query.sql).toContain("(pl.internal_cost_minor > $2::bigint)");
      expect(okPlan.query.sql).toContain(
        "CASE WHEN (SELECT app.actor_role()) = ANY(ARRAY['owner', 'member']::text[])",
      );
    }

    // Aggregate SUM(internal_cost_minor) blocked for viewer, allowed for owner!
    const aggVisible = defineProjection(sampleGraph, {
      name: "visible.agg",
      from: "proposal_lines",
      alias: "pl",
      cardinality: "one",
      scopes: ["tenant"],
      select: ({ cols }) => ({
        sumCost: expr.sum(cols.internal_cost_minor),
      }),
    });
    expectInvariantCode(
      () => aggVisible.compile(asTenant(TENANT_ID, USER_ID), {}),
      "PGCANON_VISIBLE_TO_FORBIDDEN",
    );
    const okAgg = aggVisible.compile(asTenant(TENANT_ID, USER_ID).requireRole("owner"), {});
    expect(okAgg.strategy).toBe("lateral");
  });

  it("fails closed on sink/system web reads, COLLATE C on uuid, undefined params, long aliases, unbounded lists, and non-codecs", () => {
    // Unbounded list projection rejected at defineProjection time
    expectInvariantCode(
      () =>
        defineProjection(sampleGraph, {
          name: "bad.unbounded",
          from: "proposals",
          cardinality: "many",
          scopes: ["tenant"],
          select: ({ cols }) => ({ id: cols.id }),
        }),
      "PGCANON_UNBOUNDED_LIST_PROJECTION",
    );

    // Sink & system reads rejected under app_web scope
    const sinkProj = defineProjection(sampleGraph, {
      name: "bad.sink",
      from: "outbox",
      cardinality: "many",
      scopes: ["tenant"],
      limit: 5,
      select: ({ cols }) => ({ id: cols.id }),
    });
    expectInvariantCode(
      () => sinkProj.compile(asTenant(TENANT_ID, USER_ID), {}),
      "PGCANON_SINK_READ_FORBIDDEN",
    );

    const sysProj = defineProjection(sampleGraph, {
      name: "bad.system",
      from: "webhooks",
      cardinality: "many",
      scopes: ["user"],
      limit: 5,
      select: ({ cols }) => ({ id: cols.id }),
    });
    expectInvariantCode(
      () => sysProj.compile(asUser(USER_ID), {}),
      "PGCANON_SYSTEM_READ_FORBIDDEN",
    );

    // COLLATE "C" rejected on uuid
    const badCollate = defineProjection(sampleGraph, {
      name: "bad.collate",
      from: "proposals",
      cardinality: "many",
      scopes: ["tenant"],
      limit: 5,
      orderBy: ({ cols }) => [expr.asc(expr.collateC(cols.id))],
      select: ({ cols }) => ({ id: cols.id }),
    });
    expectInvariantCode(
      () => badCollate.compile(asTenant(TENANT_ID, USER_ID), {}),
      "PGCANON_COLLATE_NON_TEXT",
    );

    // Undefined param rejected loudly
    expectInvariantCode(
      () => expr.param(undefined as unknown as string, codecs.text),
      "PGCANON_UNDEFINED_PARAM",
    );

    // Non-codec passed to expr.sql rejected loudly
    expectInvariantCode(
      () =>
        // biome-ignore lint/suspicious/noExplicitAny: adversarial non-codec probe
        expr.sql({ pgType: "text" } as any)`1`,
      "PGCANON_INVALID_CODEC",
    );

    // Alias > 63 UTF-8 bytes rejected loudly
    const longAliasProj = defineProjection(sampleGraph, {
      name: "bad.long_alias",
      from: "proposals",
      alias: "a".repeat(64),
      cardinality: "one",
      scopes: ["tenant"],
      select: ({ cols }) => ({ id: cols.id }),
    });
    expectInvariantCode(
      () => longAliasProj.compile(asTenant(TENANT_ID, USER_ID), {}),
      "PGCANON_ALIAS_TOO_LONG",
    );
  });

  it("supports canonical codecs, jsonArray, sensitive trace redaction, mixed/nullable keysets, and .toWire()/.fromWire()", () => {
    // 1. Canonical codecs & jsonArray
    const bigintArr = codecs.jsonArray(codecs.bigint);
    const bigVals = [9_007_199_254_740_993n, -42n] as const;
    const encoded = bigintArr.encode(bigVals);
    expect(encoded).toBe('["9007199254740993","-42"]');
    expect(bigintArr.decode(String(encoded))).toEqual(bigVals);
    expect(bigintArr.fromWire(bigintArr.toWire(bigVals))).toEqual(bigVals);

    // count({ as: "number" }) overflow check
    expect(codecs.countNumber.decode("42")).toBe(42);
    expectInvariantCode(
      () => codecs.countNumber.decode("9007199254740993"),
      "PGCANON_COUNT_OVERFLOW",
    );

    // 2. Auto-derived .toWire() / .fromWire() + sensitive param redaction + expr.sql(codec)
    const wireProj = defineProjection(sampleGraph, {
      name: "wire.roundtrip",
      from: "proposals",
      alias: "p",
      cardinality: "one",
      scopes: ["tenant"],
      where: ({ cols }) =>
        expr.eq(cols.title, expr.param("secret-title", codecs.text, { sensitive: true })),
      select: ({ cols }) => ({
        id: cols.id,
        totalMinor: cols.total_minor,
        createdAt: cols.created_at,
        tag: expr.sql(codecs.text)`upper(${cols.title})`,
      }),
    });

    const plan = wireProj.compile(asTenant(TENANT_ID, USER_ID), {});
    if (plan.strategy === "lateral") {
      expect(plan.query.params).toContain("secret-title");
      expect(plan.query.redactedParams).toContain("[REDACTED]");
      expect(plan.query.redactedParams).not.toContain("secret-title");
      expect(plan.query.sql).toContain("(upper(p.title))");
    }

    const sampleVal = {
      id: "01960000-0000-7000-8000-000000000099",
      totalMinor: 9_007_199_254_740_993n,
      createdAt: "2026-12-19T12:00:00.123456Z",
      tag: "HELLO",
    };
    const wire = wireProj.toWire(sampleVal);
    expect(wire.totalMinor).toBe("9007199254740993");
    expect(wireProj.fromWire(wire)).toEqual(sampleVal);

    // 3. Mixed-direction & nullable keyset predicate expansion
    const mixedKeysetProj = defineProjection(sampleGraph, {
      name: "keyset.mixed",
      from: "accounts",
      alias: "a",
      cardinality: "many",
      scopes: ["tenant"],
      limit: 10,
      includeArchived: true,
      where: ({ cols }) =>
        expr.keyset([
          {
            expr: cols.archived_at,
            value: "2026-12-19T00:00:00.000001Z",
            direction: "DESC",
            nulls: "LAST",
          },
          { expr: cols.code, value: "1000", direction: "ASC" },
        ]),
      select: ({ cols }) => ({ id: cols.id }),
    });
    const ksPlan = mixedKeysetProj.compile(asTenant(TENANT_ID, USER_ID), {});
    if (ksPlan.strategy === "lateral") {
      expect(ksPlan.query.sql).toContain(
        "(a.archived_at < $2::timestamptz) OR (a.archived_at IS NULL)",
      );
      expect(ksPlan.query.sql).toContain(
        "(a.archived_at = $3::timestamptz) AND (a.code > $4::text)",
      );
    }
  });

  it("retries 40001 serialization/recovery conflicts cleanly in run()", async () => {
    let attempts = 0;
    const fakeDriver: PgDriver = {
      async query() {
        throw new Error("unused");
      },
      async connect(): Promise<PgLeasedConnection> {
        const myAttempt = attempts;
        attempts += 1;
        const conn: PgConnection = {
          async query<TRow = Record<string, unknown>>(sql: string) {
            if (sql.includes("enter_worker")) {
              return {
                rows: [{ now_utc: "2026-12-19T12:00:00.000000Z" }] as unknown as TRow[],
                rowCount: 1,
              };
            }
            if (sql.includes("FROM public.webhooks")) {
              if (myAttempt === 0) {
                const err = Object.assign(new Error("could not serialize access"), {
                  code: "40001",
                });
                throw err;
              }
              return {
                rows: [
                  { id: "01960000-0000-7000-8000-000000000111", provider: "stripe" },
                ] as unknown as TRow[],
                rowCount: 1,
              };
            }
            return { rows: [] as TRow[], rowCount: 0 };
          },
        };
        return { ...conn, release() {} };
      },
      async close() {},
    };

    const webhookProj = defineProjection(sampleGraph, {
      name: "retry.webhooks",
      from: "webhooks",
      alias: "w",
      cardinality: "many",
      scopes: ["worker"],
      limit: 5,
      select: ({ cols }) => ({ id: cols.id, provider: cols.provider }),
    });

    const res = await run(fakeDriver, webhookProj, asSystem("worker:retry"), {}, { maxRetries: 2 });
    expect(res.status).toBe("ok");
    expect(attempts).toBe(2);
    if (res.status === "ok") {
      expect(res.value).toEqual([
        { id: "01960000-0000-7000-8000-000000000111", provider: "stripe" },
      ]);
    }
  });

  it("uses multi-column unnest(...) JOIN in batched projections for natural composite PKs and forces LEFT JOIN on companionOf secrets", () => {
    const worldGraph = defineGraph({
      chunks: defineTable("chunks", {
        scope: { kind: "world", readPolicy: "public" },
        lifecycle: { kind: "mutable" },
        definerOnly: true,
        columns: { chunk_x: col.integer(), chunk_y: col.integer(), biome: col.text() },
        primaryKey: ["chunk_x", "chunk_y"],
        grants: { app_web: { select: true } },
      }),
      chunk_secrets: defineTable("chunk_secrets", {
        scope: { kind: "world", readPolicy: "custom" },
        lifecycle: { kind: "mutable" },
        definerOnly: true,
        companionOf: { table: "chunks" },
        columns: { chunk_x: col.integer(), chunk_y: col.integer(), seed_hash: col.text() },
        primaryKey: ["chunk_x", "chunk_y"],
        grants: { app_web: { select: true } },
        foreignKeys: [
          {
            name: "chunk_secrets_fk",
            columns: ["chunk_x", "chunk_y"],
            referencesTable: "chunks",
            referencesColumns: ["chunk_x", "chunk_y"],
            onDelete: "RESTRICT",
          },
        ],
      }),
      strata: defineTable("strata", {
        scope: { kind: "world", readPolicy: "public" },
        lifecycle: { kind: "appendOnly" },
        columns: {
          chunk_x: col.integer(),
          chunk_y: col.integer(),
          depth: col.integer(),
          mineral: col.text(),
        },
        primaryKey: ["chunk_x", "chunk_y", "depth"],
        grants: { app_web: { select: true } },
      }),
    }).relations({
      chunks: {
        secret: {
          kind: "one",
          fromTable: "chunks",
          fromColumns: ["chunk_x", "chunk_y"],
          toTable: "chunk_secrets",
          toColumns: ["chunk_x", "chunk_y"],
          innerJoinSafe: true, // Even if marked safe, companionOf MUST force LEFT JOIN!
        },
        layers: {
          kind: "many",
          fromTable: "chunks",
          fromColumns: ["chunk_x", "chunk_y"],
          toTable: "strata",
          toColumns: ["chunk_x", "chunk_y"],
        },
      },
    });

    const proj = defineProjection(worldGraph, {
      name: "world.chunk_batched",
      from: "chunks",
      alias: "c",
      cardinality: "many",
      strategy: "batched",
      scopes: ["guest", "actor"],
      limit: 10,
      joins: {
        secret: { relation: "secret", table: worldGraph.tables.chunk_secrets, alias: "cs" },
      },
      select: ({ cols, joined, many }) => ({
        chunkX: cols.chunk_x,
        chunkY: cols.chunk_y,
        seedHash: joined.secret.seed_hash,
        layers: many("layers", {
          table: worldGraph.tables.strata,
          alias: "s",
          orderBy: ({ cols: sc }) => [expr.asc(sc.depth)],
          select: ({ cols: sc }) => ({ depth: sc.depth, mineral: sc.mineral }),
        }),
      }),
    });

    const plan = proj.compile(asGuest(), {}, { strategy: "batched" });
    expect(plan.strategy).toBe("batched");
    if (plan.strategy === "batched") {
      expect(plan.rootQuery.sql).toContain("LEFT JOIN public.chunk_secrets cs ON");
      const childQ = plan.branches[0]?.buildChildQuery([
        { __pgcanon_pk_0: "1", __pgcanon_pk_1: "1" },
        { __pgcanon_pk_0: "2", __pgcanon_pk_1: "2" },
        { __pgcanon_pk_0: "1", __pgcanon_pk_1: "1" }, // Duplicate deduplicated!
      ]);
      expect(childQ?.sql).toContain(
        "INNER JOIN unnest($1::integer[], $2::integer[]) AS __pgcanon_k(k0, k1) ON s.chunk_x = __pgcanon_k.k0 AND s.chunk_y = __pgcanon_k.k1",
      );
      expect(childQ?.params).toEqual([
        ["1", "2"],
        ["1", "2"],
      ]);

      // Verify exact tuple stitching separates (1,1) from (2,2) cleanly
      const stitched = plan.stitch(
        [
          { __pgcanon_pk_0: "1", __pgcanon_pk_1: "1", chunkX: "1", chunkY: "1", seedHash: null },
          { __pgcanon_pk_0: "2", __pgcanon_pk_1: "2", chunkX: "2", chunkY: "2", seedHash: "abc" },
        ],
        {
          layers: [
            { __pgcanon_fk_0: "1", __pgcanon_fk_1: "1", depth: "0", mineral: "granite" },
            { __pgcanon_fk_0: "2", __pgcanon_fk_1: "2", depth: "1", mineral: "basalt" },
          ],
        },
      );
      expect(stitched).toEqual([
        { chunkX: 1, chunkY: 1, seedHash: null, layers: [{ depth: 0, mineral: "granite" }] },
        { chunkX: 2, chunkY: 2, seedHash: "abc", layers: [{ depth: 1, mineral: "basalt" }] },
      ]);
    }

    // Actor scope also compiles cleanly
    expect(proj.compile(asActor(USER_ID), {}).strategy).toBe("batched");
  });
});
