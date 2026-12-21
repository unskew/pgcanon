/**
 * Core invariant: Pure zero-DB unit tests for the Iteration 2 `Projection`
 * compiler — golden `.sql` snapshots (`lateral`, `batched`, >50-field
 * `to_json(subselect)`, `INNER JOIN` vs `LEFT JOIN`), canonical codecs &
 * `.toWire()`/`.fromWire()`, mixed-direction/nullable keyset expansion,
 * static `expectTypeOf` + runtime AST `visibleTo` leak bans, `COLLATE "C"`
 * text-only checks, `undefined` param bans, 63-byte alias checks, and `40001`
 * read-retry behavior.
 */

import type { KernelCounterAnchorInvariant } from "@pgcanon/core/internal";
import { describe, expect, expectTypeOf, it } from "vitest";
import { compareCodeUnits } from "../src/compile-locks.js";
import { createEffectBuilders } from "../src/compile-write.js";
import {
  asActor,
  asGuest,
  asShareToken,
  asTenant,
  asUser,
  asWorker,
  codecs,
  col,
  compileCteStatement,
  compileEffect,
  compileLockStatement,
  defineGraph,
  defineProjection,
  defineTable,
  deriveLockStrength,
  expr,
  formatJsonObject,
  isPgCanonInvariantError,
  type PgConnection,
  type PgDriver,
  type PgLeasedConnection,
  type PgQueryParserPort,
  planLockOrder,
  run,
  type ScopedColumnRefs,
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
    foreignKeys: [
      {
        name: "proposals_account_fk",
        columns: ["tenant_id", "account_id"],
        referencesTable: "accounts",
        referencesColumns: ["tenant_id", "id"],
        onDelete: "RESTRICT",
      },
    ],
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
    foreignKeys: [
      {
        name: "proposal_lines_proposal_fk",
        columns: ["tenant_id", "proposal_id"],
        referencesTable: "proposals",
        referencesColumns: ["tenant_id", "id"],
        onDelete: "CASCADE",
      },
    ],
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

    const res = await run(fakeDriver, webhookProj, asWorker("worker:retry"), {}, { maxRetries: 2 });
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

  it("covers D6 batched branch limit, M7 root CTE with joins, U5 visibleTo wrappers, U8 sensitive propagation, U9 toWire with params, U10 LEFT join nullability + innerJoinSafe check", () => {
    // D6: batched branch limit uses row_number() OVER (PARTITION BY fk ORDER BY ...) <= $n
    const limitedProj = defineProjection(sampleGraph, {
      name: "d6.limited_batched",
      from: "proposals",
      alias: "p",
      cardinality: "many",
      strategy: "batched",
      scopes: ["tenant"],
      limit: 5,
      joins: {
        account: {
          relation: "account",
          table: sampleGraph.tables.accounts,
          alias: "acc",
          inner: true,
        },
      },
      orderBy: ({ cols }) => [expr.desc(cols.created_at), expr.desc(cols.id)],
      select: ({ cols, joined, many }) => ({
        id: cols.id,
        accountCode: joined.account.code,
        lines: many("lines", {
          table: sampleGraph.tables.proposal_lines,
          alias: "pl",
          orderBy: ({ cols: lc }) => [expr.asc(lc.position)],
          limit: 2,
          select: ({ cols: lc }) => ({ id: lc.id, position: lc.position }),
        }),
      }),
    });

    const bPlan = limitedProj.compile(asTenant(TENANT_ID, USER_ID), {}, { strategy: "batched" });
    expect(bPlan.strategy).toBe("batched");
    if (bPlan.strategy === "batched") {
      const childQ = bPlan.branches[0]?.buildChildQuery([
        { __pgcanon_pk_0: TENANT_ID, __pgcanon_pk_1: "01960000-0000-7000-8000-000000000099" },
      ]);
      expect(childQ?.sql).toContain(
        "pg_catalog.row_number() OVER (PARTITION BY pl.tenant_id, pl.proposal_id ORDER BY pl.position ASC) AS __pgcanon_rn",
      );
      expect(childQ?.sql).toContain("WHERE __pgcanon_ranked.__pgcanon_rn <= $3::int");
      expect(childQ?.params[2]).toBe(2);
    }

    // D6 default PK ordering when limit is set without explicit orderBy
    const pkOrderedProj = defineProjection(sampleGraph, {
      name: "d6.pk_order",
      from: "proposals",
      alias: "p",
      cardinality: "many",
      scopes: ["tenant"],
      limit: 5,
      select: ({ cols, many }) => ({
        id: cols.id,
        lines: many("lines", {
          table: sampleGraph.tables.proposal_lines,
          alias: "pl",
          limit: 3,
          select: ({ cols: lc }) => ({ id: lc.id }),
        }),
      }),
    });
    const pkPlan = pkOrderedProj.compile(asTenant(TENANT_ID, USER_ID), {}, { strategy: "batched" });
    if (pkPlan.strategy === "batched") {
      const childQ = pkPlan.branches[0]?.buildChildQuery([
        { __pgcanon_pk_0: TENANT_ID, __pgcanon_pk_1: "01960000-0000-7000-8000-000000000099" },
      ]);
      expect(childQ?.sql).toContain("ORDER BY pl.tenant_id ASC, pl.id ASC");
    }

    // M7: root CTE wraps ORDER BY ... LIMIT even when root has one-joins
    const lPlan = limitedProj.compile(asTenant(TENANT_ID, USER_ID), {}, { strategy: "lateral" });
    expect(lPlan.strategy).toBe("lateral");
    if (lPlan.strategy === "lateral") {
      expect(lPlan.query.sql).toContain("WITH root_proposals AS (");
      expect(lPlan.query.sql).toContain("INNER JOIN public.accounts acc ON");
      expect(lPlan.query.sql).toMatch(
        /WITH root_proposals AS \([\s\S]*LIMIT \$3::int[\s\S]*\)[\s\S]*LEFT JOIN LATERAL/,
      );
    }

    // U5: visibleTo mask applies at column node even when wrapped in collateC or coalesce
    const gatedGraph = defineGraph({
      items: defineTable("items", {
        scope: { kind: "tenant" },
        lifecycle: { kind: "mutable" },
        columns: {
          tenant_id: col.uuid(),
          id: col.uuid().default(),
          margin_notes: col.text().nullable().visibleTo(["tenant:owner"]),
        },
        primaryKey: ["tenant_id", "id"],
        grants: { app_web: { select: true } },
      }),
    });
    const wrappedMaskProj = defineProjection(gatedGraph, {
      name: "u5.wrapped_mask",
      from: "items",
      alias: "i",
      cardinality: "one",
      scopes: ["tenant"],
      select: ({ cols, expr: e }) => ({
        collated: e.collateC(cols.margin_notes),
        coalesced: e.coalesce(cols.margin_notes, "hidden", codecs.text),
      }),
    });
    const maskPlan = wrappedMaskProj.compile(asTenant(TENANT_ID, USER_ID), {});
    expect(maskPlan.strategy).toBe("lateral");
    if (maskPlan.strategy === "lateral") {
      const occurrences =
        maskPlan.query.sql.match(
          /CASE WHEN \(SELECT app\.actor_role\(\)\) = ANY\(ARRAY\['owner'\]::text\[\]\) THEN i\.margin_notes ELSE NULL END/g,
        ) ?? [];
      expect(occurrences).toHaveLength(2);
    }

    // U5: raw expr.sql referencing gated column fails closed when scope lacks required role
    const rawGatedProj = defineProjection(gatedGraph, {
      name: "u5.raw_gated",
      from: "items",
      alias: "i",
      cardinality: "one",
      scopes: ["tenant"],
      select: ({ expr: e }) => ({
        leak: e.sql(codecs.text)`(SELECT margin_notes)`,
      }),
    });
    expectInvariantCode(
      () => rawGatedProj.compile(asTenant(TENANT_ID, USER_ID), {}),
      "PGCANON_SQL_FRAGMENT_GATED_COLUMN",
    );
    expectInvariantCode(
      () => rawGatedProj.compile(asTenant(TENANT_ID, USER_ID).requireRole("viewer"), {}),
      "PGCANON_SQL_FRAGMENT_GATED_COLUMN",
    );
    expect(() =>
      rawGatedProj.compile(asTenant(TENANT_ID, USER_ID).requireRole("owner"), {}),
    ).not.toThrow();

    // U8: sensitive column flag propagates automatically to binary / anyArray / coalesce params
    const sensGraph = defineGraph({
      users: defineTable("users", {
        scope: { kind: "principal", userKey: "id" },
        lifecycle: { kind: "mutable" },
        columns: {
          id: col.uuid().default(),
          email: col.text().sensitive(),
        },
        primaryKey: ["id"],
        grants: { app_web: { select: true } },
      }),
    });
    const sensProj = defineProjection(sensGraph, {
      name: "u8.sensitive_pred",
      from: "users",
      alias: "u",
      cardinality: "many",
      scopes: ["user"],
      limit: 5,
      where: ({ cols, expr: e }) =>
        e.and(e.eq(cols.email, "alice@secret.test"), e.anyArray(cols.email, ["bob@secret.test"])),
      select: ({ cols, expr: e }) => ({
        id: cols.id,
        fallbackEmail: e.coalesce(cols.email, "fallback@secret.test", codecs.text),
      }),
    });
    const sPlan = sensProj.compile(asUser(USER_ID), {});
    if (sPlan.strategy === "lateral") {
      // $1 = scope userId (not sensitive), $2 = eq(email), $3 = anyArray(email), $4 = LIMIT, $5 = coalesce fallback
      expect(sPlan.query.redactedParams).toEqual([
        USER_ID,
        "[REDACTED]",
        "[REDACTED]",
        5,
        "[REDACTED]",
      ]);
    }

    // U9: toWire() / fromWire() succeed before compile() even when select references params & scope
    const paramSelectProj = defineProjection(sampleGraph, {
      name: "u9.param_in_select",
      from: "proposals",
      alias: "p",
      cardinality: "one",
      scopes: ["tenant"],
      select: ({ cols, params, expr: e }) => ({
        id: cols.id,
        totalMinor: cols.total_minor,
        isMine: e.eq(cols.created_by, (params as unknown as { readonly userId: string }).userId),
      }),
    });
    const wire = paramSelectProj.toWire({
      id: "01960000-0000-7000-8000-000000000001",
      totalMinor: 9_007_199_254_740_993n,
      isMine: true,
    } as never);
    expect(wire).toEqual({
      id: "01960000-0000-7000-8000-000000000001",
      totalMinor: "9007199254740993",
      isMine: true,
    });
    expect(paramSelectProj.fromWire(wire)).toEqual({
      id: "01960000-0000-7000-8000-000000000001",
      totalMinor: 9_007_199_254_740_993n,
      isMine: true,
    });

    // U10: LEFT JOIN columns typed T | null; inner: true keeps non-null and rejects unsafe joins
    const leftJoinProj = defineProjection(sampleGraph, {
      name: "u10.left_nullability",
      from: "proposals",
      alias: "p",
      cardinality: "one",
      scopes: ["tenant"],
      joins: {
        account: { relation: "account", table: sampleGraph.tables.accounts, alias: "acc" },
        creator: { relation: "creator", table: sampleGraph.tables.users, alias: "u" },
      },
      select: ({ cols, joined }) => {
        expectTypeOf(joined.account.code.nullable).toEqualTypeOf<true>();
        return {
          id: cols.id,
          accountCode: joined.account.code,
          creatorEmail: joined.creator.email,
        };
      },
    });
    expectTypeOf<ReturnType<typeof leftJoinProj.fromWire>["accountCode"]>().toEqualTypeOf<
      string | null
    >();
    expectTypeOf<ReturnType<typeof leftJoinProj.fromWire>["creatorEmail"]>().toEqualTypeOf<
      string | null
    >();

    // Runtime non-null assertion rejects SQL NULL in non-nullable field (and in present presence-group)
    const nonNullPlan = leftJoinProj.compile(asTenant(TENANT_ID, USER_ID), {});
    if (nonNullPlan.strategy === "lateral") {
      expectInvariantCode(
        () => nonNullPlan.decodeRows([{ id: null, accountCode: null, creatorEmail: null }]),
        "PGCANON_UNEXPECTED_NULL",
      );
    }

    // inner: true on unsafe tenant -> principal join fails closed
    const unsafeInnerProj = defineProjection(sampleGraph, {
      name: "u10.unsafe_inner",
      from: "proposals",
      alias: "p",
      cardinality: "one",
      scopes: ["tenant"],
      joins: {
        creator: {
          relation: "creator",
          table: sampleGraph.tables.users,
          alias: "u",
          inner: true,
        },
      },
      select: ({ cols, joined }) => ({ id: cols.id, email: joined.creator.email }),
    });
    expectInvariantCode(
      () => unsafeInnerProj.compile(asTenant(TENANT_ID, USER_ID), {}),
      "PGCANON_INNER_JOIN_UNSAFE",
    );

    // M10: Second domain without Anti-Todo names works cleanly for share/invite/user-bridge scopes!
    const acmeGraph = defineGraph({
      orgs: defineTable("orgs", {
        scope: { kind: "tenant", tenantKey: "id", memberUserBridge: true, tokenPolicy: "invite" },
        lifecycle: { kind: "mutable" },
        columns: { id: col.uuid().default(), label: col.text() },
        primaryKey: ["id"],
        grants: { app_web: { select: true } },
      }),
      memberships: defineTable("memberships", {
        scope: { kind: "tenant", memberUserBridge: true },
        lifecycle: { kind: "mutable" },
        columns: { tenant_id: col.uuid(), account_id: col.uuid(), role: col.text() },
        primaryKey: ["tenant_id", "account_id"],
        grants: { app_web: { select: true } },
        foreignKeys: [
          {
            name: "memberships_account_fk",
            columns: ["account_id"],
            referencesTable: "people",
            referencesColumns: ["id"],
            onDelete: "CASCADE",
          },
        ],
      }),
      people: defineTable("people", {
        scope: { kind: "principal", userKey: "id", coMemberHelper: "app.is_co_member" },
        lifecycle: { kind: "mutable" },
        columns: { id: col.uuid().default(), handle: col.text() },
        primaryKey: ["id"],
        grants: { app_web: { select: true } },
      }),
      invoices: defineTable("invoices", {
        scope: { kind: "tenant", tokenPolicy: "share" },
        lifecycle: { kind: "mutable" },
        columns: { tenant_id: col.uuid(), inv_id: col.uuid().default(), subject: col.text() },
        primaryKey: ["tenant_id", "inv_id"],
        grants: { app_web: { select: true } },
      }),
      invoice_rows: defineTable("invoice_rows", {
        scope: { kind: "tenant", tokenPolicy: "share" },
        lifecycle: { kind: "mutable" },
        columns: {
          tenant_id: col.uuid(),
          row_id: col.uuid().default(),
          invoice_fk: col.uuid(),
          memo: col.text(),
        },
        primaryKey: ["tenant_id", "row_id"],
        grants: { app_web: { select: true } },
        foreignKeys: [
          {
            name: "invoice_rows_inv_fk",
            columns: ["tenant_id", "invoice_fk"],
            referencesTable: "invoices",
            referencesColumns: ["tenant_id", "inv_id"],
            onDelete: "CASCADE",
          },
        ],
      }),
    });

    const shareChildProj = defineProjection(acmeGraph, {
      name: "m10.share_rows",
      from: "invoice_rows",
      alias: "ir",
      cardinality: "many",
      scopes: ["share"],
      limit: 10,
      select: ({ cols }) => ({ rowId: cols.row_id, memo: cols.memo }),
    });
    const sharePlan = shareChildProj.compile(asShareToken("tok"), {});
    if (sharePlan.strategy === "lateral") {
      expect(sharePlan.query.sql).toContain("ir.invoice_fk = ((SELECT app.share_resource_id()))");
      expect(sharePlan.query.sql).not.toContain("ir.proposal_id");
    }

    const userBridgeProj = defineProjection(acmeGraph, {
      name: "m10.user_memberships",
      from: "memberships",
      alias: "m",
      cardinality: "many",
      scopes: ["user"],
      limit: 10,
      select: ({ cols }) => ({ tenantId: cols.tenant_id, role: cols.role }),
    });
    const uPlan = userBridgeProj.compile(asUser(USER_ID), {});
    if (uPlan.strategy === "lateral") {
      expect(uPlan.query.sql).toContain("m.account_id = $1::uuid");
    }
  });

  it("covers D9 CTE placeholders, D5 SQL-extracted CTE checks & lock strength, D11 reconcile/where guards, and L7 identifier validation", () => {
    const scope = asTenant(TENANT_ID, USER_ID);
    const runtime = { tenantId: TENANT_ID, userId: USER_ID };

    // D9: out-of-range $n and any $n in zero-param stage throw; literals/dollar-quotes/comments untouched
    expectInvariantCode(
      () =>
        compileCteStatement(
          sampleGraph,
          "d9.empty_params",
          [
            {
              name: "s",
              readsTables: ["proposals"],
              sql: "SELECT id FROM public.proposals WHERE id = $1::uuid",
            },
          ],
          "SELECT id FROM s",
        ),
      "PGCANON_CTE_PLACEHOLDER_OUT_OF_RANGE",
    );
    expectInvariantCode(
      () =>
        compileCteStatement(
          sampleGraph,
          "d9.oob",
          [
            {
              name: "a",
              readsTables: [],
              sql: "SELECT $1::text AS x, $2::text AS y",
              params: [
                { value: "one", pgType: "text" },
                { value: "two", pgType: "text" },
              ],
            },
            {
              name: "b",
              readsTables: [],
              sql: "SELECT $2::text AS leaked",
              params: [{ value: "only-one", pgType: "text" }],
            },
          ],
          "SELECT leaked FROM b",
        ),
      "PGCANON_CTE_PLACEHOLDER_OUT_OF_RANGE",
    );
    const literalSafe = compileCteStatement(
      sampleGraph,
      "d9.literals",
      [
        {
          name: "s",
          readsTables: [],
          sql: "SELECT '$1'::text AS lit, $tag$$2$tag$ AS dq, /* $3 */ $1::text AS bound",
          params: [{ value: "real", pgType: "text" }],
        },
      ],
      "SELECT lit, dq, bound FROM s",
    );
    expect(literalSafe.sql).toContain("'$1'::text");
    expect(literalSafe.sql).toContain("$tag$$2$tag$");
    expect(literalSafe.sql).toContain("$1::text AS bound");

    // D5: undeclared RETURNING on sink, undeclared sibling RAW, DML in finalSelectSql, appendOnly lock
    const appendGraph = defineGraph({
      ledger: defineTable("ledger", {
        scope: { kind: "tenant" },
        lifecycle: { kind: "appendOnly" },
        columns: { tenant_id: col.uuid(), id: col.uuid().default(), amount: col.bigint() },
        primaryKey: ["tenant_id", "id"],
        grants: { app_web: { select: true, insert: true } },
      }),
      sink: defineTable("sink", {
        scope: { kind: "sink" },
        lifecycle: { kind: "mutable" },
        columns: { tenant_id: col.uuid(), id: col.uuid().default(), topic: col.text() },
        primaryKey: ["tenant_id", "id"],
        grants: { app_web: { insert: true } },
      }),
      docs: defineTable("docs", {
        scope: { kind: "tenant" },
        lifecycle: { kind: "mutable" },
        columns: { tenant_id: col.uuid(), id: col.uuid().default(), title: col.text() },
        primaryKey: ["tenant_id", "id"],
        grants: { app_web: { select: true, update: true, delete: true } },
        uniques: [{ name: "docs_title_uq", columns: ["tenant_id", "title"] }],
      }),
    });
    expectInvariantCode(
      () =>
        compileCteStatement(
          appendGraph,
          "d5.sink_ret",
          [
            {
              name: "s",
              readsTables: [],
              sql: "INSERT INTO public.sink (tenant_id, topic) VALUES ($1::uuid, 'x') RETURNING id",
              params: [{ value: TENANT_ID, pgType: "uuid" }],
            },
          ],
          "SELECT 1",
        ),
      "PGCANON_SINK_RETURNING",
    );
    expectInvariantCode(
      () =>
        compileCteStatement(
          appendGraph,
          "d5.append_upd",
          [{ name: "s", readsTables: [], sql: "UPDATE public.ledger SET amount = 0" }],
          "SELECT 1",
        ),
      "PGCANON_APPEND_ONLY_MUTATION",
    );
    expectInvariantCode(
      () =>
        compileCteStatement(
          appendGraph,
          "d5.append_lock",
          [{ name: "s", readsTables: [], sql: "SELECT id FROM public.ledger FOR UPDATE" }],
          "SELECT id FROM s",
        ),
      "PGCANON_APPEND_ONLY_LOCK",
    );
    expectInvariantCode(
      () =>
        compileCteStatement(
          appendGraph,
          "d5.undeclared_raw",
          [
            { name: "w", readsTables: [], sql: "UPDATE public.docs SET title = 'x'" },
            { name: "r", readsTables: [], sql: "SELECT id FROM public.docs" },
          ],
          "SELECT id FROM r",
        ),
      "PGCANON_SIBLING_CTE_RAW",
    );
    expectInvariantCode(
      () =>
        compileCteStatement(
          appendGraph,
          "d5.final_dml",
          [{ name: "s", readsTables: [], sql: "SELECT 1 AS n" }],
          "DELETE FROM public.docs",
        ),
      "PGCANON_FINAL_SELECT_DML",
    );
    // Pre-write read/lock + reading CTE alias is allowed!
    expect(() =>
      compileCteStatement(
        appendGraph,
        "d5.pre_read_ok",
        [
          {
            name: "locked_doc",
            readsTables: ["docs"],
            locksTable: "docs",
            sql: "SELECT id FROM public.docs FOR NO KEY UPDATE",
          },
          {
            name: "upd_doc",
            writesTable: "docs",
            readsTables: [],
            sql: "UPDATE public.docs SET title = 'y' FROM locked_doc WHERE public.docs.id = locked_doc.id RETURNING public.docs.id",
          },
        ],
        "SELECT id FROM upd_doc",
      ),
    ).not.toThrow();

    // compile-locks: code-unit sort, deterministic PK ORDER BY on scopeLock, tenant mismatch, deriveLockStrength wired
    expect(compareCodeUnits("b", "a")).toBe(1);
    expect(compareCodeUnits("B", "a")).toBe(-1); // strict UTF-16 code unit order (0x42 < 0x61)
    const lockPlan = planLockOrder(appendGraph, [
      { kind: "advisoryLock", key: "b" },
      { kind: "advisoryLock", key: "A" },
    ]);
    expect(lockPlan.map((l) => (l.kind === "advisoryLock" ? l.key : ""))).toEqual(["A", "b"]);
    const sharedAdv = compileLockStatement(
      appendGraph,
      { kind: "advisoryLock", key: "k", shared: true },
      scope,
      runtime,
      "lock.shared",
    );
    expect(sharedAdv.sql).toContain("pg_catalog.pg_advisory_xact_lock_shared(");
    const scopeLockQ = compileLockStatement(
      appendGraph,
      { kind: "scopeLock", table: "docs", where: { title: "a" } },
      scope,
      runtime,
      "lock.scope",
    );
    expect(scopeLockQ.sql).toContain("ORDER BY docs.tenant_id ASC, docs.id ASC");
    expectInvariantCode(
      () =>
        compileLockStatement(
          appendGraph,
          {
            kind: "scopeLock",
            table: "docs",
            where: { tenant_id: "01960000-0000-7000-8000-000000009999", id: USER_ID },
          },
          scope,
          runtime,
          "lock.mismatch",
        ),
      "PGCANON_TENANT_MISMATCH",
    );
    expect(deriveLockStrength(appendGraph.tables.docs, "update", ["title"])).toBe("FOR UPDATE");
    expectInvariantCode(
      () =>
        compileEffect(
          appendGraph,
          { kind: "update", table: "docs", set: { title: "new" }, where: { id: USER_ID } },
          scope,
          runtime,
          "d5.weak_lock",
          [
            {
              kind: "scopeLock",
              table: "docs",
              where: { id: USER_ID },
              strength: "FOR NO KEY UPDATE",
            },
          ],
        ),
      "PGCANON_LOCK_STRENGTH_TOO_WEAK",
    );

    // D11: empty where / tenant-only parentKey / duplicate IDs / merge AND src.id IS NULL
    expectInvariantCode(
      () =>
        compileEffect(
          appendGraph,
          { kind: "update", table: "docs", set: { title: "x" }, where: {} },
          scope,
          runtime,
          "d11.empty_upd",
        ),
      "PGCANON_EMPTY_WHERE",
    );
    expectInvariantCode(
      () =>
        compileEffect(
          appendGraph,
          { kind: "delete", table: "docs", where: {} },
          scope,
          runtime,
          "d11.empty_del",
        ),
      "PGCANON_EMPTY_WHERE",
    );
    expectInvariantCode(
      () =>
        compileEffect(
          sampleGraph,
          {
            kind: "reconcileChildren",
            table: "proposal_lines",
            parentKey: {},
            idColumn: "id",
            columns: ["position"],
            rows: [],
          },
          scope,
          runtime,
          "d11.empty_parent",
        ),
      "PGCANON_EMPTY_PARENT_KEY",
    );
    expectInvariantCode(
      () =>
        compileEffect(
          sampleGraph,
          {
            kind: "reconcileChildren",
            table: "proposal_lines",
            parentKey: { proposal_id: USER_ID },
            idColumn: "id",
            columns: ["position"],
            rows: [
              { id: "01960000-0000-7000-8000-000000000011", values: { position: 1 } },
              { id: "01960000-0000-7000-8000-000000000011", values: { position: 2 } },
            ],
          },
          scope,
          runtime,
          "d11.dup_id",
        ),
      "PGCANON_DUPLICATE_RECONCILE_ID",
    );
    const mergeQs = compileEffect(
      sampleGraph,
      {
        kind: "reconcileChildren",
        table: "proposal_lines",
        parentKey: { proposal_id: USER_ID },
        idColumn: "id",
        columns: ["position"],
        mode: "merge",
        rows: [{ id: "01960000-0000-7000-8000-000000000011", values: { position: 1 } }],
      },
      scope,
      runtime,
      "d11.merge_guard",
    );
    expect(mergeQs[0]?.sql).toContain("WHEN NOT MATCHED BY TARGET AND src.id IS NULL THEN INSERT");

    // L7: invalid op name (comment injection) rejected
    expectInvariantCode(
      () =>
        compileCteStatement(
          appendGraph,
          "bad */ SELECT 1 /*",
          [{ name: "s", readsTables: [], sql: "SELECT 1" }],
          "SELECT 1",
        ),
      "PGCANON_INVALID_OPERATION_NAME",
    );
  });

  it("enforces graph-typed createEffectBuilders (WriteSurfaceOf, global/appendOnly bans, sink RETURNING, counter columns)", () => {
    const typedGraph = defineGraph({
      currencies: defineTable("currencies", {
        scope: { kind: "global", public: true },
        lifecycle: { kind: "mutable" },
        columns: { code: col.text(), minor_units: col.smallint() },
        primaryKey: ["code"],
        grants: { app_web: { select: true } },
      }),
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
          title: col.text(),
          credited_minor: col.bigint().default(),
          version: col.integer().default(),
        },
        primaryKey: ["tenant_id", "id"],
        grants: { app_web: { select: true, insert: true, update: ["title", "version"] } },
      }),
      ledger_transactions: defineTable("ledger_transactions", {
        scope: { kind: "tenant" },
        lifecycle: { kind: "appendOnly" },
        columns: {
          tenant_id: col.uuid(),
          id: col.uuid().default(),
          description: col.text(),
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
          pruneFunction: "app.prune_outbox",
        },
        columns: {
          tenant_id: col.uuid(),
          id: col.uuid().default(),
          topic: col.text(),
          status: col.text().default(),
          created_at: col.timestamptz().default(),
        },
        primaryKey: ["tenant_id", "id"],
        grants: { app_web: { insert: true }, app_worker: { select: true, update: ["status"] } },
      }),
    }).invariants([
      {
        kind: "counterOnAnchor",
        name: "tenants_last_owner",
        anchorTable: "tenants",
        counterColumn: "owner_count",
        sourceTable: "proposals",
        ownerRole: "invariant_owner",
        triggerName: "trg_owner_count",
        constraintName: "tenants_last_owner",
        readPredicateSql: "owner_count >= 1",
        recomputeSql: "SELECT 1",
      },
      {
        kind: "counterOnAnchor",
        name: "proposals_credit_cap",
        anchorTable: "proposals",
        counterColumn: "credited_minor",
        sourceTable: "ledger_transactions",
        ownerRole: "invariant_owner",
        triggerName: "trg_credited_minor",
        constraintName: "proposals_credit_cap",
        readPredicateSql: "credited_minor >= 0",
        recomputeSql: "SELECT 0",
      },
    ]);

    // Preserve literal counterOnAnchor tuples (mirrors Graph<TTables, TInvariants>)
    type CounterTypedGraph = Omit<typeof typedGraph, "spec"> & {
      readonly spec: Omit<(typeof typedGraph)["spec"], "invariants"> & {
        readonly invariants: readonly [
          KernelCounterAnchorInvariant & {
            readonly anchorTable: "tenants";
            readonly counterColumn: "owner_count";
          },
          KernelCounterAnchorInvariant & {
            readonly anchorTable: "proposals";
            readonly counterColumn: "credited_minor";
          },
        ];
      };
    };

    const fx = createEffectBuilders(typedGraph as unknown as CounterTypedGraph);
    const scope = asTenant(TENANT_ID, USER_ID);
    const runtime = { tenantId: TENANT_ID, userId: USER_ID };

    // Valid effects return standard EffectNodes that compile cleanly
    const insProp = fx.insert("proposals", { title: "Deal A" }, { returning: ["id"] });
    expect(insProp.kind).toBe("insert");
    expect(compileEffect(typedGraph, insProp, scope, runtime, "fx.ins")[0]?.sql).toContain(
      "INSERT INTO public.proposals",
    );

    const insLedger = fx.insert("ledger_transactions", { description: "Entry 1" });
    expect(insLedger.kind).toBe("insert");

    const bulkLedger = fx.bulkInsert(
      "ledger_transactions",
      ["description"],
      [{ description: "A" }, { description: "B" }],
    );
    expect(bulkLedger.kind).toBe("insertMany");

    const updProp = fx.update(
      "proposals",
      { title: "Deal B" },
      { id: USER_ID },
      { expectedVersion: { column: "version", value: 1 }, returning: ["id", "version"] },
    );
    expect(updProp.kind).toBe("update");
    expect(compileEffect(typedGraph, updProp, scope, runtime, "fx.upd")[0]?.sql).toContain(
      "WHERE tenant_id = $2::uuid\n   AND id = $3::uuid\n   AND version = $4::integer",
    );

    const delProp = fx.delete("proposals", { id: USER_ID }, { returningOld: ["id"] });
    expect(delProp.kind).toBe("delete");

    // Static compile-time bans proven via @ts-expect-error (checked by pnpm typecheck):
    expectInvariantCode(() => {
      // @ts-expect-error global read-only table cannot be inserted
      fx.insert("currencies", { code: "USD", minor_units: 2 });
    }, "PGCANON_GLOBAL_READ_ONLY");
    expectInvariantCode(() => {
      // @ts-expect-error global read-only table cannot be bulk-inserted
      fx.bulkInsert("currencies", ["code"], [{ code: "USD" }]);
    }, "PGCANON_GLOBAL_READ_ONLY");
    expectInvariantCode(() => {
      // @ts-expect-error global read-only table cannot be updated
      fx.update("currencies", { minor_units: 3 }, { code: "USD" });
    }, "PGCANON_GLOBAL_READ_ONLY");
    expectInvariantCode(() => {
      // @ts-expect-error global read-only table cannot be deleted
      fx.delete("currencies", { code: "USD" });
    }, "PGCANON_GLOBAL_READ_ONLY");
    expectInvariantCode(() => {
      // @ts-expect-error appendOnly table cannot be updated
      fx.update("ledger_transactions", { description: "tampered" }, { id: USER_ID });
    }, "PGCANON_APPEND_ONLY_MUTATION");
    expectInvariantCode(() => {
      // @ts-expect-error appendOnly table cannot be deleted
      fx.delete("ledger_transactions", { id: USER_ID });
    }, "PGCANON_APPEND_ONLY_MUTATION");
    expectInvariantCode(() => {
      // @ts-expect-error sink table forbids RETURNING
      fx.insert("outbox_messages", { topic: "t" }, { returning: ["id"] });
    }, "PGCANON_SINK_RETURNING");
    expectInvariantCode(() => {
      // @ts-expect-error counterOnAnchor column tenants.owner_count is forbidden in insert
      fx.insert("tenants", { name: "Acme", owner_count: 1 });
    }, "PGCANON_COUNTER_COLUMN_WRITE");
    expectInvariantCode(() => {
      // @ts-expect-error counterOnAnchor column tenants.owner_count is forbidden in update
      fx.update("tenants", { owner_count: 9 }, { id: TENANT_ID });
    }, "PGCANON_COUNTER_COLUMN_WRITE");
    expectInvariantCode(() => {
      // @ts-expect-error counterOnAnchor column proposals.credited_minor is forbidden in update
      fx.update("proposals", { credited_minor: 5n }, { id: USER_ID });
    }, "PGCANON_COUNTER_COLUMN_WRITE");
    expectInvariantCode(() => {
      // @ts-expect-error counterOnAnchor column proposals.credited_minor is forbidden in bulkInsert
      fx.bulkInsert("proposals", ["title", "credited_minor"], [{ title: "X", credited_minor: 1n }]);
    }, "PGCANON_COUNTER_COLUMN_WRITE");
    expectInvariantCode(() => {
      fx.update(
        "proposals",
        { title: "X" },
        { id: USER_ID },
        // @ts-expect-error counterOnAnchor column proposals.credited_minor is forbidden in setExprs
        { setExprs: { credited_minor: expr.lit(0n, codecs.bigint) } },
      );
    }, "PGCANON_COUNTER_COLUMN_WRITE");

    // @ts-expect-error unknown column rejected on insert
    fx.insert("proposals", { title: "Ok", not_a_col: 123 });
    // @ts-expect-error unknown column rejected on update
    fx.update("proposals", { not_a_col: 123 }, { id: USER_ID });
  });

  it("tightens static visibleTo checks across mixed scopes, system-only columns, and explicit role narrowing", () => {
    const strictGraph = defineGraph({
      records: defineTable("records", {
        scope: { kind: "tenant" },
        lifecycle: { kind: "mutable" },
        columns: {
          tenant_id: col.uuid(),
          id: col.uuid().default(),
          margin: col.bigint().visibleTo(["tenant:owner", "tenant:member"]),
          sys_note: col.text().visibleTo(["system"]),
        },
        primaryKey: ["tenant_id", "id"],
        grants: { app_web: { select: true } },
      }),
    });

    type RecordsTbl = typeof strictGraph.tables.records;
    expectTypeOf<ScopedColumnRefs<RecordsTbl, readonly ["tenant"]>["margin"]>().not.toBeNever();
    expectTypeOf<
      ScopedColumnRefs<RecordsTbl, readonly ["tenant"], readonly ["owner"]>["margin"]
    >().not.toBeNever();
    expectTypeOf<
      ScopedColumnRefs<RecordsTbl, readonly ["tenant"], readonly ["viewer"]>["margin"]
    >().toBeNever();
    expectTypeOf<
      ScopedColumnRefs<RecordsTbl, readonly ["tenant"], readonly ["owner", "viewer"]>["margin"]
    >().toBeNever();
    expectTypeOf<
      ScopedColumnRefs<RecordsTbl, readonly ["tenant", "share"]>["margin"]
    >().toBeNever();
    expectTypeOf<ScopedColumnRefs<RecordsTbl, readonly ["system"]>["margin"]>().toBeNever();
    expectTypeOf<ScopedColumnRefs<RecordsTbl, readonly ["tenant"]>["sys_note"]>().toBeNever();
    expectTypeOf<ScopedColumnRefs<RecordsTbl, readonly ["system"]>["sys_note"]>().not.toBeNever();

    // defineProjection rejects visibleTo column under mixed ["tenant", "share"] scopes
    defineProjection(strictGraph, {
      name: "strict.mixed_scope_never",
      from: "records",
      alias: "r",
      cardinality: "one",
      scopes: ["tenant", "share"],
      select: ({ cols }) => {
        expectTypeOf(cols.margin).toEqualTypeOf<never>();
        // @ts-expect-error visibleTo(["tenant:owner", "tenant:member"]) collapses to never when "share" is allowed
        const _bad: string = cols.margin.columnName;
        void _bad;
        return { id: cols.id };
      },
    });
    // defineProjection rejects tenant-only visibleTo column under ["system"] scope
    defineProjection(strictGraph, {
      name: "strict.system_never",
      from: "records",
      alias: "r",
      cardinality: "one",
      scopes: ["system"],
      select: ({ cols }) => {
        expectTypeOf(cols.margin).toEqualTypeOf<never>();
        expectTypeOf(cols.sys_note).not.toBeNever();
        return { id: cols.id, sysNote: cols.sys_note };
      },
    });
    // defineProjection rejects system-only visibleTo column under ["tenant"] scope
    defineProjection(strictGraph, {
      name: "strict.tenant_sys_never",
      from: "records",
      alias: "r",
      cardinality: "one",
      scopes: ["tenant"],
      select: ({ cols }) => {
        expectTypeOf(cols.sys_note).toEqualTypeOf<never>();
        return { id: cols.id, margin: cols.margin };
      },
    });
  });

  it("extracts CTE reads/writes/locks/RETURNING directly from optional libpg_query PgQueryParserPort AST", () => {
    const astGraph = defineGraph({
      ledger: defineTable("ledger", {
        scope: { kind: "tenant" },
        lifecycle: { kind: "appendOnly" },
        columns: { tenant_id: col.uuid(), id: col.uuid().default(), amount: col.bigint() },
        primaryKey: ["tenant_id", "id"],
        grants: { app_web: { select: true, insert: true } },
      }),
      sink: defineTable("sink", {
        scope: { kind: "sink" },
        lifecycle: { kind: "mutable" },
        columns: { tenant_id: col.uuid(), id: col.uuid().default(), topic: col.text() },
        primaryKey: ["tenant_id", "id"],
        grants: { app_web: { insert: true } },
      }),
      docs: defineTable("docs", {
        scope: { kind: "tenant" },
        lifecycle: { kind: "mutable" },
        columns: { tenant_id: col.uuid(), id: col.uuid().default(), title: col.text() },
        primaryKey: ["tenant_id", "id"],
        grants: { app_web: { select: true, update: true, delete: true } },
      }),
    });

    const makeStubParser = (
      map: Readonly<Record<string, Readonly<Record<string, unknown>>>>,
    ): PgQueryParserPort => ({
      parse: (sql) => {
        const stmt = map[sql.trim()];
        if (stmt === undefined) throw new Error(`Unexpected SQL in stub parser: ${sql}`);
        return { stmts: [{ stmt }] };
      },
    });

    // 1. Nested writable CTE inside a SELECT subquery mutating an appendOnly table (aliased)
    const nestedSql =
      "SELECT 1 FROM (WITH x AS (DELETE FROM public.ledger AS l RETURNING l.id) SELECT id FROM x) sub";
    const nestedParser = makeStubParser({
      [nestedSql]: {
        SelectStmt: {
          fromClause: [
            {
              RangeSubselect: {
                subquery: {
                  SelectStmt: {
                    withClause: {
                      ctes: [
                        {
                          CommonTableExpr: {
                            ctename: "x",
                            ctequery: {
                              DeleteStmt: {
                                relation: {
                                  schemaname: "public",
                                  relname: "ledger",
                                  alias: { aliasname: "l" },
                                },
                                returningList: [{ ResTarget: {} }],
                              },
                            },
                          },
                        },
                      ],
                    },
                    fromClause: [{ RangeVar: { relname: "x" } }],
                  },
                },
              },
            },
          ],
        },
      },
      "SELECT 1": { SelectStmt: { targetList: [{ ResTarget: {} }] } },
    });
    expectInvariantCode(
      () =>
        compileCteStatement(
          astGraph,
          "ast.nested_append_del",
          [{ name: "s", readsTables: [], sql: nestedSql }],
          "SELECT 1",
          undefined,
          { sqlParser: nestedParser },
        ),
      "PGCANON_APPEND_ONLY_MUTATION",
    );

    // 2. FOR UPDATE OF l targeting an aliased appendOnly table caught via PG AST
    const lockSql = "SELECT l.id FROM public.docs d JOIN public.ledger l ON true FOR UPDATE OF l";
    const lockParser = makeStubParser({
      [lockSql]: {
        SelectStmt: {
          fromClause: [
            {
              JoinExpr: {
                larg: {
                  RangeVar: { schemaname: "public", relname: "docs", alias: { aliasname: "d" } },
                },
                rarg: {
                  RangeVar: { schemaname: "public", relname: "ledger", alias: { aliasname: "l" } },
                },
              },
            },
          ],
          lockingClause: [
            {
              LockingClause: {
                strength: "LCS_FORUPDATE",
                lockedRels: [{ RangeVar: { relname: "l" } }],
              },
            },
          ],
        },
      },
      "SELECT id FROM s": { SelectStmt: { fromClause: [{ RangeVar: { relname: "s" } }] } },
    });
    expectInvariantCode(
      () =>
        compileCteStatement(
          astGraph,
          "ast.aliased_lock",
          [{ name: "s", readsTables: [], sql: lockSql }],
          "SELECT id FROM s",
          undefined,
          { sqlParser: lockParser },
        ),
      "PGCANON_APPEND_ONLY_LOCK",
    );

    // 3. Nested writable CTE inside finalSelectSql rejected as PGCANON_FINAL_SELECT_DML
    const finalDmlSql = "WITH d AS (DELETE FROM public.docs RETURNING id) SELECT id FROM d";
    const finalParser = makeStubParser({
      "SELECT 1 AS ok": { SelectStmt: { targetList: [{ ResTarget: {} }] } },
      [finalDmlSql]: {
        SelectStmt: {
          withClause: {
            ctes: [
              {
                CommonTableExpr: {
                  ctename: "d",
                  ctequery: {
                    DeleteStmt: {
                      relation: { schemaname: "public", relname: "docs" },
                      returningList: [{ ResTarget: {} }],
                    },
                  },
                },
              },
            ],
          },
          fromClause: [{ RangeVar: { relname: "d" } }],
        },
      },
    });
    expectInvariantCode(
      () =>
        compileCteStatement(
          astGraph,
          "ast.final_dml",
          [{ name: "s", readsTables: [], sql: "SELECT 1 AS ok" }],
          finalDmlSql,
          undefined,
          { sqlParser: finalParser },
        ),
      "PGCANON_FINAL_SELECT_DML",
    );

    // 4. INSERT ... ON CONFLICT DO UPDATE on appendOnly + RETURNING on sink caught from AST
    const upsertSql = "INSERT INTO public.ledger (id) VALUES (1) ON CONFLICT DO UPDATE SET id = 1";
    const upsertParser = makeStubParser({
      [upsertSql]: {
        InsertStmt: {
          relation: { schemaname: "public", relname: "ledger" },
          onConflictClause: { action: "ONCONFLICT_UPDATE" },
        },
      },
      "SELECT 1": { SelectStmt: {} },
    });
    expectInvariantCode(
      () =>
        compileCteStatement(
          astGraph,
          "ast.upsert_append",
          [{ name: "s", readsTables: [], sql: upsertSql }],
          "SELECT 1",
          undefined,
          { sqlParser: upsertParser },
        ),
      "PGCANON_APPEND_ONLY_MUTATION",
    );

    const sinkRetSql = "INSERT INTO public.sink (topic) VALUES ('x') RETURNING id";
    const sinkParser = makeStubParser({
      [sinkRetSql]: {
        InsertStmt: {
          relation: { schemaname: "public", relname: "sink" },
          returningList: [{ ResTarget: {} }],
        },
      },
      "SELECT 1": { SelectStmt: {} },
    });
    expectInvariantCode(
      () =>
        compileCteStatement(
          astGraph,
          "ast.sink_ret",
          [{ name: "s", readsTables: [], sql: sinkRetSql }],
          "SELECT 1",
          undefined,
          { sqlParser: sinkParser },
        ),
      "PGCANON_SINK_RETURNING",
    );

    // 5. Async-only parser fails closed loudly; multi-statement & parse errors wrap cleanly
    const asyncParser: PgQueryParserPort = {
      parse: async () => ({ stmts: [{ stmt: { SelectStmt: {} } }] }),
    };
    expectInvariantCode(
      () =>
        compileCteStatement(
          astGraph,
          "ast.async_parser",
          [{ name: "s", readsTables: [], sql: "SELECT 1" }],
          "SELECT 1",
          undefined,
          { sqlParser: asyncParser },
        ),
      "PGCANON_CTE_PARSER_ASYNC",
    );

    const multiParser: PgQueryParserPort = {
      parse: () => ({ stmts: [{ stmt: { SelectStmt: {} } }, { stmt: { SelectStmt: {} } }] }),
    };
    expectInvariantCode(
      () =>
        compileCteStatement(
          astGraph,
          "ast.multi_stmt",
          [{ name: "s", readsTables: [], sql: "SELECT 1" }],
          "SELECT 1",
          undefined,
          { sqlParser: multiParser },
        ),
      "PGCANON_SQL_FRAGMENT_MULTI_STMT",
    );

    // 6. AST-based unconsumed lock CTE is NOT fooled by a plain identifier in a SELECT alias
    const lockStageSql = "SELECT id FROM public.docs FOR NO KEY UPDATE";
    const unconsumedParser = makeStubParser({
      [lockStageSql]: {
        SelectStmt: {
          fromClause: [{ RangeVar: { schemaname: "public", relname: "docs" } }],
          lockingClause: [{ LockingClause: { strength: "LCS_FORNOKEYUPDATE" } }],
        },
      },
      "SELECT 1 AS locked_doc": { SelectStmt: { targetList: [{ ResTarget: {} }] } },
    });
    expectInvariantCode(
      () =>
        compileCteStatement(
          astGraph,
          "ast.unconsumed_lock",
          [{ name: "locked_doc", locksTable: "docs", readsTables: ["docs"], sql: lockStageSql }],
          "SELECT 1 AS locked_doc",
          undefined,
          { sqlParser: unconsumedParser },
        ),
      "PGCANON_UNCONSUMED_LOCK_CTE",
    );
  });
});
