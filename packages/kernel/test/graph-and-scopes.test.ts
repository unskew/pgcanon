/**
 * Core invariant: Pure zero-DB unit tests proving fail-closed `defineGraph`
 * validations, unforgeable `WeakSet`-branded scopes, static TS `appendOnly`
 * write-surface omission (`expectTypeOf`), and lock-safe `ALTER POLICY` guard diffing.
 */

import { describe, expect, expectTypeOf, it } from "vitest";
import type {
  CatalogSnapshot,
  InsertRowOf,
  RowOf,
  UpdateRowOf,
  WriteSurfaceOf,
} from "../src/index.js";
import {
  asShareToken,
  asSystem,
  assertValidScope,
  asTenant,
  asUser,
  col,
  defineGraph,
  defineTable,
  emitCatalogGuards,
  isPgCanonInvariantError,
  isValidScope,
} from "../src/index.js";

function expectInvariantCode(fn: () => unknown, code: string): void {
  try {
    fn();
    expect.unreachable(`Expected PgCanonInvariantError(${code})`);
  } catch (err) {
    expect(isPgCanonInvariantError(err) && err.code === code, `Got: ${String(err)}`).toBe(true);
  }
}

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
    const w = asSystem("worker:billing");
    const sys = w.forTenant(t.tenantId, "monthly settlement");
    const sh = asShareToken("share-token-xyz");

    for (const s of [u, inv, t, tOwner, w, sys, sh]) {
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
      columns: [],
      policies: [
        {
          table: "items",
          name: "items_web_select",
          permissive: true,
          command: "SELECT",
          roles: ["app_web"],
          qual: "true", // Weakened!
          withCheck: null,
        },
        {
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
      privileges: { schemaCreate: {}, tablePrivs: {}, columnUpdatePrivs: {}, anyColumnPrivs: {} },
    };

    const diffed = emitCatalogGuards(graph, { existingCatalog: driftedSnap });
    const sql = diffed.toSql();
    expect(sql).toContain("DROP POLICY rogue_open ON public.items;");
    expect(sql).toContain("ALTER POLICY items_web_select ON public.items TO app_web");
    expect(sql).not.toContain("CREATE POLICY items_web_select");
  });
});
