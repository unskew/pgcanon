/**
 * Core invariant: Pure zero-DB unit tests proving fail-closed `defineGraph`
 * validations, unforgeable `WeakSet`-branded scopes, static TS `appendOnly`
 * write-surface omission (`expectTypeOf`), and lock-safe `ALTER POLICY` guard diffing.
 */

import {
  assertValidCodec,
  codecs,
  defineCodec,
  isPgCodec,
  nullableField,
  outputShape,
  shape,
} from "@pgcanon/core";
import type { CodecShapeValue, CodecShapeWire } from "@pgcanon/core/internal";
import { describe, expect, expectTypeOf, it } from "vitest";
import type {
  CatalogSnapshot,
  InsertRowOf,
  RowOf,
  UpdateRowOf,
  WriteSurfaceOf,
} from "../src/index.js";
import {
  asActor,
  asGuest,
  asShareToken,
  asSystem,
  assertValidScope,
  asTenant,
  asUser,
  asWorker,
  col,
  defineGraph,
  defineTable,
  emitCatalogGuards,
  isValidScope,
} from "../src/index.js";
import { expectInvariantCode } from "./expect-invariant.js";

describe("Iteration 1 — Pure Graph Validations, WeakSet Scopes & Guard Diffing", () => {
  it("fails closed on every illegal Graph configuration", () => {
    const tenants = defineTable("tenants", {
      scope: { kind: "tenant", tenantKey: "id" },
      lifecycle: { kind: "mutable" },
      columns: { id: col.uuid().default(), owner_count: col.integer().default() },
      primaryKey: ["id"],
      grants: { app_web: { select: true } },
    });

    // 1. system table with tenant_id
    expectInvariantCode(
      () =>
        defineGraph({
          bad_sys: defineTable("bad_sys", {
            scope: { kind: "system" },
            lifecycle: { kind: "mutable" },
            columns: { id: col.uuid(), tenant_id: col.uuid() },
            primaryKey: ["id"],
            grants: { app_worker: { select: true } },
          }),
        }),
      "PGCANON_GRAPH_SYSTEM_TENANT_ID",
    );

    // 2. system table granting SELECT to app_web
    expectInvariantCode(
      () =>
        defineGraph({
          bad_sys: defineTable("bad_sys", {
            scope: { kind: "system" },
            lifecycle: { kind: "mutable" },
            columns: { id: col.uuid() },
            primaryKey: ["id"],
            grants: { app_web: { select: true } },
          }),
        }),
      "PGCANON_GRAPH_SYSTEM_WEB_GRANT",
    );

    // 3. sink table granting SELECT to app_web
    expectInvariantCode(
      () =>
        defineGraph({
          bad_sink: defineTable("bad_sink", {
            scope: { kind: "sink" },
            lifecycle: { kind: "mutable" },
            columns: { tenant_id: col.uuid(), id: col.uuid() },
            primaryKey: ["tenant_id", "id"],
            grants: { app_web: { select: true, insert: true } },
          }),
        }),
      "PGCANON_GRAPH_SINK_WEB_SELECT",
    );

    // 4. tenant table PK not leading with tenant_id
    expectInvariantCode(
      () =>
        defineGraph({
          bad_tenant: defineTable("bad_tenant", {
            scope: { kind: "tenant" },
            lifecycle: { kind: "mutable" },
            columns: { tenant_id: col.uuid(), id: col.uuid() },
            primaryKey: ["id"],
            grants: { app_web: { select: true } },
          }),
        }),
      "PGCANON_GRAPH_TENANT_PK",
    );

    // 5. appendOnly table granting UPDATE to app_web
    expectInvariantCode(
      () =>
        defineGraph({
          bad_ao: defineTable("bad_ao", {
            scope: { kind: "tenant" },
            lifecycle: { kind: "appendOnly" },
            columns: { tenant_id: col.uuid(), id: col.uuid() },
            primaryKey: ["tenant_id", "id"],
            grants: { app_web: { select: true, update: true } },
          }),
        }),
      "PGCANON_GRAPH_APPEND_ONLY_GRANT",
    );

    // 6. ON DELETE CASCADE on appendOnly table
    expectInvariantCode(
      () =>
        defineGraph({
          tenants,
          bad_cascade: defineTable("bad_cascade", {
            scope: { kind: "tenant" },
            lifecycle: { kind: "appendOnly" },
            columns: { tenant_id: col.uuid(), id: col.uuid() },
            primaryKey: ["tenant_id", "id"],
            grants: { app_web: { select: true, insert: true } },
            foreignKeys: [
              {
                name: "bad_fk",
                columns: ["tenant_id"],
                referencesTable: "tenants",
                referencesColumns: ["id"],
                onDelete: "CASCADE",
              },
            ],
          }),
        }),
      "PGCANON_GRAPH_APPEND_ONLY_CASCADE",
    );

    // 7. Counter column granted UPDATE to app_web
    expectInvariantCode(
      () =>
        defineGraph({
          tenants: defineTable("tenants", {
            scope: { kind: "tenant", tenantKey: "id" },
            lifecycle: { kind: "mutable" },
            columns: { id: col.uuid().default(), owner_count: col.integer().default() },
            primaryKey: ["id"],
            grants: { app_web: { select: true, update: ["owner_count"] } },
          }),
        }).invariants([
          {
            kind: "counterOnAnchor",
            name: "last_owner",
            anchorTable: "tenants",
            counterColumn: "owner_count",
            sourceTable: "tenants",
            ownerRole: "invariant_owner",
            triggerName: "t",
            constraintName: "c",
            readPredicateSql: "owner_count >= 1",
            recomputeSql: "SELECT 1",
          },
        ]),
      "PGCANON_GRAPH_COUNTER_FORGERY",
    );

    // 8. SECURITY DEFINER missing pg_temp last in search_path
    expectInvariantCode(
      () =>
        defineGraph({ tenants }).functions([
          {
            schema: "app",
            name: "bad_definer",
            argTypes: [],
            owner: "invariant_owner",
            securityDefiner: true,
            searchPath: ["pg_catalog", "public"],
            executeRoles: ["app_web"],
          },
        ]),
      "PGCANON_GRAPH_DEFINER_SEARCH_PATH",
    );

    // 9. SECURITY DEFINER owned by migrator
    expectInvariantCode(
      () =>
        defineGraph({ tenants }).functions([
          {
            schema: "app",
            name: "bad_owner",
            argTypes: [],
            owner: "migrator",
            securityDefiner: true,
            searchPath: ["pg_catalog", "app", "pg_temp"],
            executeRoles: ["app_web"],
          },
        ]),
      "PGCANON_GRAPH_DEFINER_OWNER",
    );
  });

  it("brands scopes via module-private WeakSet and rejects forged plain objects", () => {
    const u = asUser("01960000-0000-7000-8000-000000000001");
    const inv = u.withInvitation("secret-invite-token");
    const t = asTenant("01960000-0000-7000-8000-000000000010", u.userId);
    const tOwner = t.requireRole("owner", "member");
    const w = asWorker("worker:billing");
    const sys = asSystem("worker:billing", t.tenantId, "monthly settlement");
    const sysViaWorker = w.forTenant(t.tenantId, "monthly settlement");
    const sh = asShareToken("share-token-xyz");

    for (const s of [u, inv, t, tOwner, w, sys, sysViaWorker, sh]) {
      expect(isValidScope(s)).toBe(true);
      expect(Object.isFrozen(s)).toBe(true);
      expect(assertValidScope(s)).toBe(s);
    }

    expect(tOwner.requiredRoles).toEqual(["owner", "member"]);
    expect(inv.kind).toBe("invite");
    expect(sys.kind).toBe("system");

    // Forged plain objects (even with Symbol.for properties) MUST fail closed!
    const forged = {
      kind: "tenant",
      roleTier: "app_web",
      tenantId: t.tenantId,
      userId: u.userId,
      requiredRoles: ["owner"],
      [Symbol.for("pgcanon/scope")]: true,
    };
    expect(isValidScope(forged)).toBe(false);
    expectInvariantCode(() => assertValidScope(forged), "PGCANON_FORGED_SCOPE");
    expectInvariantCode(() => asUser("   "), "PGCANON_INVALID_SCOPE_ARG");
    expectInvariantCode(() => t.requireRole(), "PGCANON_EMPTY_REQUIRED_ROLES");
  });

  it("statically omits update/delete on appendOnly tables and infers lossless RowOf types", () => {
    const ledgerEntry = defineTable("ledger_entries", {
      scope: { kind: "tenant" },
      lifecycle: { kind: "appendOnly" },
      columns: {
        tenant_id: col.uuid(),
        id: col.uuid().default(),
        amount_minor: col.bigint(),
        note: col.text().nullable(),
        created_at: col.timestamptz().default(),
      },
      primaryKey: ["tenant_id", "id"],
      grants: { app_web: { select: true, insert: true } },
    });

    type EntryRow = RowOf<typeof ledgerEntry>;
    type EntryInsert = InsertRowOf<typeof ledgerEntry>;
    type EntryUpdate = UpdateRowOf<typeof ledgerEntry>;
    type EntryWriteSurface = WriteSurfaceOf<typeof ledgerEntry>;

    expectTypeOf<EntryRow["amount_minor"]>().toEqualTypeOf<bigint>();
    expectTypeOf<EntryRow["note"]>().toEqualTypeOf<string | null>();
    expectTypeOf<EntryInsert["tenant_id"]>().toEqualTypeOf<string>();
    expectTypeOf<EntryUpdate>().toEqualTypeOf<never>();
    expectTypeOf<keyof EntryWriteSurface>().toEqualTypeOf<"insert">();
  });

  it("emits lock-safe per-table batches and prefers ALTER POLICY when diffing a live snapshot", () => {
    const items = defineTable("items", {
      scope: { kind: "tenant" },
      lifecycle: { kind: "mutable" },
      columns: { tenant_id: col.uuid(), id: col.uuid().default() },
      primaryKey: ["tenant_id", "id"],
      grants: { app_web: { select: true } },
    });

    const graph = defineGraph({ items }).policies([
      {
        name: "items_web_select",
        table: "items",
        permissive: true,
        command: "SELECT",
        roles: ["app_web"],
        using: "tenant_id = (SELECT app.current_tenant_id())",
      },
    ]);

    const fresh = emitCatalogGuards(graph, { lockTimeout: "1500ms" });
    expect(fresh.batches).toHaveLength(1);
    expect(fresh.batches[0]?.sql).toContain("SET LOCAL lock_timeout = '1500ms';");
    expect(fresh.batches[0]?.sql).toContain("CREATE POLICY items_web_select");

    const driftedSnap: CatalogSnapshot = {
      serverVersionNum: 180_007,
      schemas: ["public", "app"],
      runtimeRoles: ["app_web", "app_worker"],
      tables: [
        {
          schema: "public",
          name: "items",
          owner: "migrator",
          rlsEnabled: true,
          rlsForced: true,
          hasPublicGrants: false,
          comment: "pgcanon:scope=tenant lifecycle=mutable",
          isPartitioned: false,
        },
      ],
      partitions: [],
      views: [],
      matviews: [],
      columns: [
        {
          schema: "public",
          table: "items",
          name: "tenant_id",
          pgType: "uuid",
          notNull: true,
          hasDefault: false,
          generated: false,
        },
        {
          schema: "public",
          table: "items",
          name: "id",
          pgType: "uuid",
          notNull: true,
          hasDefault: true,
          generated: false,
        },
      ],
      policies: [
        {
          schema: "public",
          table: "items",
          name: "items_web_select",
          permissive: true,
          command: "SELECT",
          roles: ["app_web"],
          qual: "true", // Weakened!
          withCheck: null,
        },
        {
          schema: "public",
          table: "items",
          name: "rogue_open",
          permissive: true,
          command: "SELECT",
          roles: ["app_web"],
          qual: "true",
          withCheck: null,
        },
      ],
      constraints: [],
      indexes: [],
      triggers: [],
      roles: [],
      runtimeMemberships: [],
      functions: [],
      defaultAcls: [],
      parameterAcls: [],
      privileges: {
        schemaCreate: {},
        tablePrivs: {
          "public.items": {
            app_web: {
              SELECT: true,
              INSERT: false,
              UPDATE: false,
              DELETE: true,
              TRUNCATE: false,
              REFERENCES: true,
              TRIGGER: false,
            },
          },
        },
        columnPrivs: {
          "public.items": {
            app_web: {
              SELECT: ["tenant_id", "id"],
              INSERT: [],
              UPDATE: ["id"],
            },
          },
        },
        anyColumnPrivs: {},
      },
    };

    const diffed = emitCatalogGuards(graph, { existingCatalog: driftedSnap });
    const sql = diffed.toSql();
    expect(sql).toContain("DROP POLICY rogue_open ON public.items;");
    expect(sql).toContain("ALTER POLICY items_web_select ON public.items TO app_web");
    expect(sql).not.toContain("CREATE POLICY items_web_select");
    expect(sql).toContain("REVOKE DELETE ON TABLE public.items FROM app_web;");
    expect(sql).toContain("REVOKE REFERENCES ON TABLE public.items FROM app_web;");
    expect(sql).toContain("REVOKE UPDATE ON TABLE public.items FROM app_web;");
    expect(sql).not.toContain("GRANT SELECT ON TABLE public.items TO app_web;");

    const reference = driftedSnap.policies[0];
    if (reference === undefined) throw new Error("Missing policy fixture");
    const crossSchema = emitCatalogGuards(graph, {
      existingCatalog: driftedSnap,
      expectedPolicies: [reference, { ...reference, schema: "elsewhere", qual: "false" }],
    });
    expect(crossSchema.toSql()).not.toContain("ALTER POLICY items_web_select");
    expectInvariantCode(
      () =>
        emitCatalogGuards(graph, {
          existingCatalog: driftedSnap,
          expectedPolicies: [reference, reference],
        }),
      "PGCANON_DUPLICATE_EXPECTED_POLICY",
    );
    expectInvariantCode(
      () =>
        emitCatalogGuards(graph, {
          existingCatalog: driftedSnap,
          referenceCatalog: { ...driftedSnap, serverVersionNum: 170_000 },
        }),
      "PGCANON_PG_MAJOR_MISMATCH",
    );

    const literalGraph = defineGraph({ items }).policies([
      {
        name: "items_web_select",
        table: "items",
        permissive: true,
        command: "SELECT",
        roles: ["app_web"],
        using: "current_user = 'Name  Here'",
      },
    ]);
    const changedLiteral = emitCatalogGuards(literalGraph, {
      existingCatalog: {
        ...driftedSnap,
        policies: [{ ...reference, qual: "current_user = 'name here'" }],
      },
    });
    expect(changedLiteral.toSql()).toContain("USING (current_user = 'Name  Here')");

    const publicColumns = emitCatalogGuards(graph, {
      existingCatalog: {
        ...driftedSnap,
        tables: driftedSnap.tables.map((table) => ({
          ...table,
          hasPublicColumnGrants: true,
          explicitAcl: [
            { grantee: "app_web", grantor: "migrator", privilege: "SELECT", column: "tenant_id" },
            { grantee: "PUBLIC", grantor: "migrator", privilege: "SELECT", column: "id" },
          ],
        })),
      },
    }).toSql();
    expect(publicColumns).toContain("REVOKE ALL ON TABLE public.items FROM PUBLIC;");
    expect(publicColumns).toContain("GRANT SELECT ON TABLE public.items TO app_web;");
  });

  it("quotes guard identifiers and renders declared UPDATE OF and WHEN restrictions", () => {
    const table = defineTable("select", {
      schema: "Mixed Case",
      scope: { kind: "tenant" },
      lifecycle: { kind: "mutable" },
      columns: { tenant_id: col.uuid(), id: col.uuid(), "A B": col.text(), values: col.uuid() },
      primaryKey: ["tenant_id", "id"],
      grants: { "Role One": { select: ["id", "A B", "values"] } },
      triggers: [
        {
          name: 'Filter"rows',
          functionName: "app.CheckChanges",
          timing: "BEFORE",
          events: ["UPDATE"],
          updateOf: ["A B"],
          when: '(old."A B" IS DISTINCT FROM new."A B")',
        },
      ],
    });
    const sql = emitCatalogGuards(
      defineGraph({ select: table }).policies([
        {
          name: "select policy",
          table: "select",
          command: "SELECT",
          permissive: true,
          roles: ["Role One"],
          using: "true",
        },
      ]),
    ).toSql();
    expect(sql).toContain(
      'GRANT SELECT (id, "A B", "values") ON TABLE "Mixed Case"."select" TO "Role One";',
    );
    expect(sql).toContain('CREATE POLICY "select policy" ON "Mixed Case"."select"');
    expect(sql).toContain('TRIGGER "Filter""rows" BEFORE UPDATE OF "A B" ON "Mixed Case"."select"');
    expect(sql).toContain(
      'WHEN ((old."A B" IS DISTINCT FROM new."A B")) EXECUTE FUNCTION app."CheckChanges"();',
    );
  });

  it("supports scope: 'world', asGuest/asActor, definerOnly, companionOf, coalescing queue, freezePayload, and lockOrder", () => {
    const guest = asGuest();
    const actor = asActor("01960000-0000-7000-8000-000000000077");
    expect(isValidScope(guest)).toBe(true);
    expect(isValidScope(actor)).toBe(true);
    expect(guest.kind).toBe("guest");
    expect(actor.kind).toBe("actor");

    const worldGraph = defineGraph({
      chunks: defineTable("chunks", {
        scope: { kind: "world", readPolicy: "public" },
        lifecycle: { kind: "mutable" },
        definerOnly: true,
        columns: { chunk_x: col.integer(), chunk_y: col.integer(), biome: col.text() },
        primaryKey: ["chunk_x", "chunk_y"],
        grants: {
          app_web: { select: true },
          invariant_owner: { select: true, insert: true, update: true },
        },
      }),
      chunk_secrets: defineTable("chunk_secrets", {
        scope: { kind: "world", readPolicy: "custom" },
        lifecycle: { kind: "mutable" },
        definerOnly: true,
        companionOf: { table: "chunks" },
        columns: { chunk_x: col.integer(), chunk_y: col.integer(), hidden_seed: col.text() },
        primaryKey: ["chunk_x", "chunk_y"],
        grants: { app_web: { select: true } },
        foreignKeys: [
          {
            name: "chunk_secrets_parent_fk",
            columns: ["chunk_x", "chunk_y"],
            referencesTable: "chunks",
            referencesColumns: ["chunk_x", "chunk_y"],
            onDelete: "RESTRICT",
          },
        ],
      }),
      tile_dirty_outbox: defineTable("tile_dirty_outbox", {
        scope: { kind: "world", readPolicy: "custom" },
        lifecycle: {
          kind: "queue",
          claimable: true,
          mode: "coalescing",
          revColumn: "dirty_rev",
          retentionDays: 7,
          ageColumn: "updated_at",
          mutableDeliveryColumns: ["status", "available_at", "updated_at"],
          pruneFunction: "app.prune_tile_outbox",
        },
        columns: {
          chunk_x: col.integer(),
          chunk_y: col.integer(),
          dirty_rev: col.bigint().default(),
          status: col.text().default(),
          available_at: col.timestamptz().default(),
          updated_at: col.timestamptz().default(),
        },
        primaryKey: ["chunk_x", "chunk_y"],
        grants: {
          app_worker: { select: true, update: ["status", "available_at", "updated_at"] },
        },
      }),
    })
      .invariants([
        {
          kind: "states",
          table: "chunks",
          column: "biome",
          initial: ["active"],
          transitions: { active: ["sealed"], sealed: [] },
          freezePayload: true,
          constraintName: "chunks_state",
          triggerName: "chunks_state_trg",
        },
      ])
      .lockOrder(["chunks", "chunk_secrets"]);

    expect(worldGraph.spec.lockOrder).toEqual(["chunks", "chunk_secrets"]);
    const guardsSql = emitCatalogGuards(worldGraph).toSql();
    expect(guardsSql).toContain(
      "pgcanon:scope=world lifecycle=mutable readPolicy=public definerOnly=true",
    );
    expect(guardsSql).toContain(
      "pgcanon:scope=world lifecycle=queue readPolicy=custom retentionDays=7 mode=coalescing",
    );
    expect(guardsSql).toContain("CREATE OR REPLACE FUNCTION app.pgcanon_state_chunks_biome()");
    expect(guardsSql).toContain("payload columns on");
    expect(guardsSql).toContain("CREATE OR REPLACE TRIGGER chunks_freeze_delete");
    expect(guardsSql).toContain("CREATE OR REPLACE TRIGGER chunks_freeze_truncate");

    // Unique index not leading with tenant_id fails closed at Graph definition time
    expectInvariantCode(
      () =>
        defineGraph({
          bad_uq_idx: defineTable("bad_uq_idx", {
            scope: { kind: "tenant" },
            lifecycle: { kind: "mutable" },
            columns: { tenant_id: col.uuid(), id: col.uuid(), title: col.text() },
            primaryKey: ["tenant_id", "id"],
            indexes: [{ name: "bad_title_uq", columns: ["title"], unique: true }],
            grants: { app_web: { select: true } },
          }),
        }),
      "PGCANON_GRAPH_TENANT_UNIQUE",
    );

    // Definer search_path containing `public` before `pg_temp` fails closed
    expectInvariantCode(
      () =>
        defineGraph({}).functions([
          {
            schema: "app",
            name: "bad_sp_public",
            argTypes: [],
            owner: "invariant_owner",
            securityDefiner: true,
            searchPath: ["pg_catalog", "public", "pg_temp"],
            executeRoles: [],
          },
        ]),
      "PGCANON_GRAPH_DEFINER_SEARCH_PATH",
    );

    // Allow-list rejects undeclared custom role as definer owner
    expectInvariantCode(
      () =>
        defineGraph({}).functions([
          {
            schema: "app",
            name: "bad_custom_owner",
            argTypes: [],
            owner: "unlisted_role",
            securityDefiner: true,
            searchPath: ["pg_catalog", "app", "pg_temp"],
            executeRoles: [],
          },
        ]),
      "PGCANON_GRAPH_DEFINER_OWNER",
    );

    // Fail-closed checks: definerOnly with app_web DML, coalescing revColumn writable by app_worker, invalid lockOrder
    expectInvariantCode(
      () =>
        defineGraph({
          bad_definer: defineTable("bad_definer", {
            scope: { kind: "world", readPolicy: "public" },
            lifecycle: { kind: "mutable" },
            definerOnly: true,
            columns: { id: col.uuid() },
            primaryKey: ["id"],
            grants: { app_web: { select: true, insert: true } },
          }),
        }),
      "PGCANON_GRAPH_DEFINER_ONLY_DML",
    );

    expectInvariantCode(
      () =>
        defineGraph({
          bad_coal: defineTable("bad_coal", {
            scope: { kind: "world", readPolicy: "custom" },
            lifecycle: {
              kind: "queue",
              claimable: true,
              mode: "coalescing",
              revColumn: "dirty_rev",
              retentionDays: 7,
              ageColumn: "updated_at",
              mutableDeliveryColumns: ["status"],
              pruneFunction: "app.prune",
            },
            columns: {
              id: col.integer(),
              dirty_rev: col.bigint(),
              status: col.text(),
              updated_at: col.timestamptz(),
            },
            primaryKey: ["id"],
            grants: { app_worker: { select: true, update: ["status", "dirty_rev"] } },
          }),
        }),
      "PGCANON_GRAPH_COALESCING_REV_FORGERY",
    );

    expectInvariantCode(
      () => worldGraph.lockOrder(["chunks", "nonexistent"]),
      "PGCANON_GRAPH_LOCK_ORDER",
    );
  });

  it("validates custom defineCodec(), extended PG 18 codecs, and nested codec-shape round-trips", () => {
    // 1. Open WeakSet-backed defineCodec()
    const trimmed = defineCodec<string, string>({
      name: "trimmed_text",
      pgType: "text",
      sqlExpr: (c) => c,
      sqlJsonExpr: (c) => c,
      decode: (raw) => raw.trim(),
      decodeJson: (raw) => String(raw).trim(),
      encode: (v) => v.trim(),
      toWire: (v) => v.trim(),
      fromWire: (w) => String(w).trim(),
    });
    expect(isPgCodec(trimmed)).toBe(true);
    expect(Object.isFrozen(trimmed)).toBe(true);
    expect(assertValidCodec(trimmed, "test")).toBe(trimmed);
    expect(trimmed.decode("  hi  ")).toBe("hi");

    // Forged object fails closed
    expect(
      isPgCodec({
        name: "trimmed_text",
        pgType: "text",
        sqlExpr: (c: string) => c,
        sqlJsonExpr: (c: string) => c,
        decode: (r: string) => r,
        decodeJson: (r: unknown) => r,
        encode: (v: string) => v,
        toWire: (v: string) => v,
        fromWire: (w: unknown) => w,
      }),
    ).toBe(false);

    // Invalid pgType / missing hook / empty name rejected
    expectInvariantCode(
      () =>
        defineCodec({
          ...trimmed,
          name: "   ",
        }),
      "PGCANON_INVALID_CODEC",
    );
    expectInvariantCode(
      () =>
        defineCodec({
          ...trimmed,
          pgType: "text; DROP TABLE users",
        }),
      "PGCANON_INVALID_PG_TYPE",
    );
    expectInvariantCode(
      () =>
        defineCodec({
          ...trimmed,
          fromWire: undefined as unknown as (w: unknown) => string,
        }),
      "PGCANON_INVALID_CODEC",
    );

    // 2. Extended PG 18 built-in codecs + col.* builders
    expect(codecs.date.decode("2026-12-19")).toBe("2026-12-19");
    expect(codecs.date.fromWire("2026-02-28")).toBe("2026-02-28");
    expectInvariantCode(() => codecs.date.decode("2026-02-30"), "PGCANON_INVALID_DATE");
    expectInvariantCode(() => codecs.date.decode("12/19/2026"), "PGCANON_INVALID_DATE");

    expect(codecs.bytea.decode("\\xDEADBEEF")).toBe("\\xdeadbeef");
    expect(codecs.bytea.encode("\\x")).toBe("\\x");
    expect(codecs.bytea.sqlExpr("payload")).toBe("('\\x' || pg_catalog.encode(payload, 'hex'))");
    expectInvariantCode(() => codecs.bytea.decode("deadbeef"), "PGCANON_INVALID_BYTEA");
    expectInvariantCode(() => codecs.bytea.decode("\\x0"), "PGCANON_INVALID_BYTEA");

    expect(codecs.interval.decode("P1Y2M3DT4H5M6.5S")).toBe("P1Y2M3DT4H5M6.5S");
    expect(codecs.interval.decode("P-1DT-2H")).toBe("P-1DT-2H");
    expect(codecs.interval.decode("PT0S")).toBe("PT0S");
    expectInvariantCode(() => codecs.interval.decode("1 day"), "PGCANON_INVALID_INTERVAL");
    expectInvariantCode(() => codecs.interval.decode("PT"), "PGCANON_INVALID_INTERVAL");

    const weirdTexts = ["alpha", 'has "quote"', "has,comma", "back\\slash", "NULL", ""];
    expect(codecs.textArray.decode(JSON.stringify(weirdTexts))).toEqual(weirdTexts);
    expect(codecs.textArray.encode(weirdTexts)).toBe(
      '{"alpha","has \\"quote\\"","has,comma","back\\\\slash","NULL",""}',
    );
    // 1. Direct codec SQL expressions (1D built-in arrays guard dimensionality & 1-based lower bounds)
    expect(codecs.textArray.sqlExpr("tags")).toContain("pg_catalog.array_ndims(tags) > 1");
    expect(codecs.textArray.sqlExpr("tags")).toContain("pg_catalog.array_lower(tags, 1)");
    expect(codecs.textArray.sqlExpr("tags")).toContain("pg_catalog.to_json(tags)");

    const u1 = "01960000-0000-7000-8000-000000000001";
    const u2 = "01960000-0000-7000-8000-000000000002";
    expect(codecs.uuidArray.decode(JSON.stringify([u1, u2]))).toEqual([u1, u2]);
    expect(codecs.uuidArray.fromWire([u1])).toEqual([u1]);
    expectInvariantCode(
      () => codecs.uuidArray.decode(JSON.stringify(["not-a-uuid"])),
      "PGCANON_INVALID_UUID_ARRAY",
    );

    const statusEnum = codecs.pgEnum("public.claim_state", ["open", "closed"]);
    expect(statusEnum.pgType).toBe("public.claim_state");
    expect(statusEnum.decode("open")).toBe("open");
    expectInvariantCode(() => statusEnum.decode("bogus"), "PGCANON_INVALID_ENUM");
    expectInvariantCode(() => codecs.pgEnum("public.bad;drop", ["a"]), "PGCANON_INVALID_PG_TYPE");

    const range = "[2026-01-01T00:00:00.000000Z,2026-01-02T00:00:00.000000Z)";
    expect(codecs.tstzrange.decode(range)).toBe(range);
    expect(codecs.tstzrange.decode("empty")).toBe("empty");
    expect(codecs.tstzrange.decode("(,2026-01-02T00:00:00.000000Z]")).toBe(
      "(,2026-01-02T00:00:00.000000Z]",
    );
    expectInvariantCode(
      () => codecs.tstzrange.decode("[2026-01-01 00:00:00+00,)"),
      "PGCANON_INVALID_TSTZRANGE",
    );
    expect(codecs.tstzrange.sqlExpr("window")).toContain("WHEN (window) IS NULL THEN NULL");
    expect(codecs.tstzrange.sqlExpr("window")).toContain("app.canonical_instant");

    // col.* builders wire cleanly into defineTable
    const richTable = defineTable("rich_items", {
      scope: { kind: "global", public: true },
      lifecycle: { kind: "mutable" },
      columns: {
        id: col.uuid(),
        due_on: col.date(),
        digest: col.bytea(),
        ttl: col.interval(),
        tags: col.textArray(),
        refs: col.uuidArray(),
        state: col.pgEnum("public.claim_state", ["open", "closed"]),
        active_window: col.tstzrange(),
      },
      primaryKey: ["id"],
      grants: {},
    });
    type RichRow = RowOf<typeof richTable>;
    expectTypeOf<RichRow["tags"]>().toEqualTypeOf<readonly string[]>();
    expectTypeOf<RichRow["state"]>().toEqualTypeOf<"open" | "closed">();

    // 3. Flat backwards-compatible outputShape + structured nested shape.*
    const flatShape = outputShape({
      id: codecs.uuid,
      total: codecs.bigint,
      note: nullableField(codecs.text),
    });
    expect(flatShape.fromWire(flatShape.toWire({ id: u1, total: 99n, note: null }))).toEqual({
      id: u1,
      total: 99n,
      note: null,
    });

    const nestedSpec = {
      id: codecs.uuid,
      header: shape.object({
        createdAt: codecs.timestamptz,
        digest: codecs.bytea,
        totalMinor: codecs.bigint,
        label: shape.nullable(codecs.text),
      }),
      lines: shape.array(
        shape.object({
          lineId: codecs.uuid,
          amountMinor: codecs.bigint,
        }),
      ),
      optionalMeta: shape.nullable(
        shape.object({
          tags: codecs.textArray,
          scores: shape.array(shape.nullable(codecs.bigint)),
        }),
      ),
    };
    type NestedValue = CodecShapeValue<typeof nestedSpec>;
    type NestedWire = CodecShapeWire<typeof nestedSpec>;
    expectTypeOf<NestedValue["header"]["totalMinor"]>().toEqualTypeOf<bigint>();
    expectTypeOf<NestedWire["header"]["totalMinor"]>().toEqualTypeOf<string>();
    expectTypeOf<NestedValue["lines"]>().toEqualTypeOf<
      readonly { readonly lineId: string; readonly amountMinor: bigint }[]
    >();
    expectTypeOf<NestedValue["optionalMeta"]>().toEqualTypeOf<{
      readonly tags: readonly string[];
      readonly scores: readonly (bigint | null)[];
    } | null>();

    const nested = outputShape(nestedSpec);
    const sampleVal: NestedValue = {
      id: u1,
      header: {
        createdAt: "2026-12-19T12:00:00.123456Z",
        digest: "\\xabcd",
        totalMinor: 9007199254740993n,
        label: null,
      },
      lines: [{ lineId: u2, amountMinor: 42n }],
      optionalMeta: { tags: ["a", "b"], scores: [1n, null, 3n] },
    };
    const wire = nested.toWire(sampleVal);
    expect(wire).toEqual({
      id: u1,
      header: {
        createdAt: "2026-12-19T12:00:00.123456Z",
        digest: "\\xabcd",
        totalMinor: "9007199254740993",
        label: null,
      },
      lines: [{ lineId: u2, amountMinor: "42" }],
      optionalMeta: { tags: ["a", "b"], scores: ["1", null, "3"] },
    });
    expect(nested.fromWire(wire)).toEqual(sampleVal);
    expect(
      nested.decodeRow({
        id: u1,
        header: JSON.stringify(wire.header),
        lines: JSON.stringify(wire.lines),
        optionalMeta: null,
      }),
    ).toEqual({
      ...sampleVal,
      optionalMeta: null,
    });

    // Fail-closed nested checks
    expectInvariantCode(
      () => nested.fromWire({ ...wire, header: "not-an-object" }),
      "PGCANON_WIRE_OBJECT",
    );
    expectInvariantCode(
      () => nested.fromWire({ ...wire, lines: { bad: true } }),
      "PGCANON_WIRE_ARRAY",
    );
    expectInvariantCode(
      () => nested.fromWire({ ...wire, header: { ...wire.header, totalMinor: null } }),
      "PGCANON_WIRE_NULL",
    );
    expectInvariantCode(
      () =>
        nested.decodeRow({
          id: u1,
          header: "null",
          lines: "[]",
          optionalMeta: null,
        }),
      "PGCANON_JSON_OBJECT",
    );
  });
});
