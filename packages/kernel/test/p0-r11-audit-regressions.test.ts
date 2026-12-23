/**
 * Core invariant: Round 11 audit regression suite (Claude Opus XHigh + GPT-6.3-Astra XHigh)
 * verifying every confirmed High, Medium, and Low fix across unit tests and live PG 18.7:
 * - Astra H1: non-throwing `safeReleaseConnection` ensures throwing `release()` hooks (including
 *   real `pg.Pool` `'release'` listeners) never overwrite confirmed `applied`, `replayed`,
 *   `CommitUnknown`, or queue outcomes and report errors via `onReleaseError`.
 * - Astra H2: internal constraint triggers (`pg_trigger.tgisinternal AND tgconstraint <> 0`) are
 *   introspected and compared (OID-free) across both sides of FKs, deferrable UNIQUE constraints,
 *   and live-only extra partitions (`CONSTRAINT_TRIGGER_DRIFT`).
 * - Astra H3: unfinished concurrent partition detach (`pg_inherits.inhdetachpending`) is caught
 *   with `PARTITION_DETACH_PENDING` and excluded from compatible-mode sub-partition coverage.
 * - Opus M1: `pg_extension` + `pg_depend` (`deptype='e'`) member inventories catch `ALTER EXTENSION
 *   ... ADD TABLE/FUNCTION` (`EXTRA_EXTENSION_MEMBER` / `EXTRA_EXTENSION`), and extension-attached
 *   partitions/`INHERITS` children are never hidden from table/partition introspection.
 * - Opus L1: transitive descendant protection inside `diffCatalogSnapshots` ensures child-side
 *   `--ignore-schema` / `--ignore-table` can never hide attached partitions or `INHERITS` children.
 * - Astra M1: `normalizePgConnectionString` / `rewritePgConnectionString` guarantee byte-for-byte
 *   database-name round-trip fidelity with `pg.Client` (`a/b`, `data:work`, `a+b`, `my db`) and
 *   fail closed (`PGCANON_UNREPRESENTABLE_DATABASE_NAME`) on URI-unrepresentable names (`.`, `?`, `#`).
 * - Astra M2: `compatible`-mode default validation enforces target PostgreSQL type/range bounds
 *   (rejecting `40000::smallint`, `(40000)::smallint`, and oversized `varchar(3)` defaults).
 * - Astra M3: identity-owned sequence declarative options (`pg_sequence`, excluding mutable
 *   `last_value`) are diffed (`COLUMN_IDENTITY_DRIFT`).
 * - Astra M4: `verifyOverlay` enforces non-null integer validation on implicit `attempts` and
 *   implicit `lease_epoch` identically with `defineQueue` / `queueFromOverlay`.
 * - Astra M5: initial keyed `withScope` execution canonicalizes output through `toWire` + JSON +
 *   `fromWire` before `COMMIT` so initial and replayed results are byte-for-byte identical.
 * - Astra M6: role-setting drift preserves global vs per-database provenance and emits
 *   scope-accurate `IN DATABASE` remediation (or descriptive guidance when provenance is absent).
 * - Astra M7 + Opus L2: `loadSqlMigrationsFromDir` follows valid `.sql` symlinks, rejects broken
 *   symlinks, and propagates unreadable subdirectory errors (`PGCANON_MIGRATION_DIR_UNREADABLE`).
 * - Astra L1: `defineCodec` and `assertPgTypeName` share one type validator (accepting
 *   `timestamp(3) with time zone` and rejecting invalid `timestamp with time zone(3)`).
 * - Astra L2: `pgbouncer.ts` bounds readiness probing & cleanup strictly to one 5s deadline.
 */

import { chmod, mkdir, mkdtemp, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
  asTenant,
  codecs,
  createPgDriver,
  defineCodec,
  fromPgPool,
  isPgCanonInvariantError,
  outputShape,
  type PgDriver,
  type PgLeasedConnection,
  type PgQueryResult,
} from "@pgcanon/core";
import { normalizePgConnectionString, rewritePgConnectionString } from "@pgcanon/core/internal";
import {
  cloneTemplateDatabase,
  prepareTemplateDatabase,
  type TemplateDatabaseHandle,
} from "@pgcanon/pgtest";
import { claimQueueBatch, compileOverlayLock, defineQueue, withScope } from "@pgcanon/tx";
import {
  type CatalogSnapshot,
  defineOverlay,
  diffCatalogSnapshots,
  emitBootstrapSql,
  emitTenantEntrySql,
  introspectCatalogRaw,
  loadSqlMigrationsFromDir,
  verifyAgainstReference,
  verifyOverlay,
  verifyRuntimeContract,
} from "@pgcanon/verify";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";

const TENANT_A = "019e0000-0000-7000-8000-0000000011a1";
const USER_A = "019e0000-0000-7000-8000-0000000011b1";

async function expectInvariant(fn: () => unknown, code: string): Promise<void> {
  try {
    await fn();
    expect.unreachable(`Expected PgCanonInvariantError(${code})`);
  } catch (err) {
    expect(isPgCanonInvariantError(err) && err.code === code, `Got: ${String(err)}`).toBe(true);
  }
}

describe("Round 11 pre-0.1.0 audit regressions (Opus XHigh + Astra XHigh)", () => {
  const { adminUrl } = inject("pgTestConfig");
  let baseTemplate: TemplateDatabaseHandle;

  beforeAll(async () => {
    baseTemplate = await prepareTemplateDatabase({
      adminUrl,
      templateName: "pgc_r11_base_tpl",
      replaceExisting: true,
      migratorPassword: "pgcanon_migrator",
      migrations: [
        {
          name: "0001_bootstrap_no_sys.sql",
          sql: emitBootstrapSql({
            includeSystemTables: false,
            passwords: {
              migrator: "pgcanon_migrator",
              appWeb: "pgcanon_app_web",
              appWorker: "pgcanon_app_worker",
            },
          }),
        },
        {
          name: "0002_domain.sql",
          sql: `
            SET ROLE migrator;

            CREATE TABLE public.tenants (
              id uuid PRIMARY KEY
            );
            CREATE TABLE public.users (
              id uuid PRIMARY KEY
            );
            CREATE TABLE public.tenant_members (
              tenant_id uuid NOT NULL REFERENCES public.tenants(id),
              user_id uuid NOT NULL REFERENCES public.users(id),
              role text NOT NULL,
              PRIMARY KEY (tenant_id, user_id)
            );

            CREATE TABLE public.accounts (
              tenant_id uuid NOT NULL REFERENCES public.tenants(id),
              id integer NOT NULL,
              balance integer NOT NULL DEFAULT 0,
              PRIMARY KEY (tenant_id, id)
            );
            ALTER TABLE public.accounts ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.accounts FORCE ROW LEVEL SECURITY;
            REVOKE ALL ON TABLE public.accounts FROM PUBLIC;
            GRANT SELECT, INSERT, UPDATE ON TABLE public.accounts TO app_web;
            CREATE POLICY accounts_web_ceiling ON public.accounts AS RESTRICTIVE FOR ALL TO app_web
              USING (app.scope_kind() = 'tenant' AND tenant_id = app.current_tenant_id() AND app.web_scope_proven())
              WITH CHECK (app.scope_kind() = 'tenant' AND tenant_id = app.current_tenant_id() AND app.web_scope_proven());
            CREATE POLICY accounts_web_access ON public.accounts AS PERMISSIVE FOR ALL TO app_web
              USING (true) WITH CHECK (true);

            -- Unattached table used to test child-side ignore bypass via ALTER TABLE ... INHERIT
            CREATE TABLE public.acct_import (
              tenant_id uuid NOT NULL,
              id integer NOT NULL,
              balance integer NOT NULL DEFAULT 0
            );
            ALTER TABLE public.acct_import ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.acct_import FORCE ROW LEVEL SECURITY;
            REVOKE ALL ON TABLE public.acct_import FROM PUBLIC;

            -- Partitioned table with FK referencing tenants (tests internal RI triggers on BOTH sides)
            CREATE TABLE public.orders (
              tenant_id uuid NOT NULL REFERENCES public.tenants(id),
              region integer NOT NULL,
              id integer NOT NULL,
              PRIMARY KEY (tenant_id, region, id)
            ) PARTITION BY LIST (region);
            ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.orders FORCE ROW LEVEL SECURITY;
            REVOKE ALL ON TABLE public.orders FROM PUBLIC;
            CREATE TABLE public.orders_default PARTITION OF public.orders DEFAULT;
            ALTER TABLE public.orders_default ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.orders_default FORCE ROW LEVEL SECURITY;
            REVOKE ALL ON TABLE public.orders_default FROM PUBLIC;

            -- Partitioned table without a DEFAULT partition for real PG 18.7 interrupted DETACH CONCURRENTLY (H3)
            CREATE TABLE public.detach_events (
              region integer NOT NULL,
              id integer NOT NULL,
              PRIMARY KEY (region, id)
            ) PARTITION BY LIST (region);
            ALTER TABLE public.detach_events ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.detach_events FORCE ROW LEVEL SECURITY;
            REVOKE ALL ON TABLE public.detach_events FROM PUBLIC;
            CREATE TABLE public.detach_events_r1 PARTITION OF public.detach_events FOR VALUES IN (1);
            ALTER TABLE public.detach_events_r1 ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.detach_events_r1 FORCE ROW LEVEL SECURITY;
            REVOKE ALL ON TABLE public.detach_events_r1 FROM PUBLIC;

            -- Deferrable UNIQUE constraint (backed by internal unique_key_recheck trigger)
            CREATE TABLE public.unique_items (
              id integer PRIMARY KEY,
              code text NOT NULL,
              CONSTRAINT unique_items_code_uq UNIQUE (code) DEFERRABLE INITIALLY DEFERRED
            );
            ALTER TABLE public.unique_items ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.unique_items FORCE ROW LEVEL SECURITY;
            REVOKE ALL ON TABLE public.unique_items FROM PUBLIC;

            -- Identity column for M3 declarative pg_sequence verification
            CREATE TABLE public.id_items (
              id bigint GENERATED BY DEFAULT AS IDENTITY (START WITH 1 INCREMENT BY 1 MAXVALUE 1000000),
              label text NOT NULL,
              PRIMARY KEY (id)
            );
            ALTER TABLE public.id_items ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.id_items FORCE ROW LEVEL SECURITY;
            REVOKE ALL ON TABLE public.id_items FROM PUBLIC;

            -- Queue table for H1 queue safeReleaseConnection test
            CREATE TABLE public.jobs (
              tenant_id uuid NOT NULL REFERENCES public.tenants(id),
              id uuid NOT NULL,
              status text NOT NULL DEFAULT 'pending',
              available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
              attempts integer NOT NULL DEFAULT 0,
              lease_epoch bigint NOT NULL DEFAULT 0,
              updated_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
              PRIMARY KEY (tenant_id, id)
            );
            ALTER TABLE public.jobs ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.jobs FORCE ROW LEVEL SECURITY;
            REVOKE ALL ON TABLE public.jobs FROM PUBLIC;
            GRANT SELECT, INSERT, UPDATE ON TABLE public.jobs TO app_web;
            CREATE POLICY jobs_web_ceiling ON public.jobs AS RESTRICTIVE FOR ALL TO app_web
              USING (app.scope_kind() = 'tenant' AND tenant_id = app.current_tenant_id() AND app.web_scope_proven())
              WITH CHECK (app.scope_kind() = 'tenant' AND tenant_id = app.current_tenant_id() AND app.web_scope_proven());
            CREATE POLICY jobs_web_access ON public.jobs AS PERMISSIVE FOR ALL TO app_web
              USING (true) WITH CHECK (true);

            RESET ROLE;
          `,
        },
        {
          name: "0003_system_and_entry.sql",
          sql: [
            emitBootstrapSql({
              createRoles: false,
              pinRoleSettings: false,
              managePublicSchema: false,
              includeSystemTables: true,
              tenantsTable: "public.tenants",
            }),
            emitTenantEntrySql({
              usersTable: "public.users",
              membersTable: "public.tenant_members",
            }),
          ].join("\n"),
        },
      ],
    });
  });

  afterAll(async () => {
    await baseTemplate.drop();
  });

  it("Astra M1 + M2 + M4 + M6 (synthetic) + L1 + L2 (unit): URI database round-trip, default bounds, implicit queue counters, role provenance guidance, unified pgType validation, and PgBouncer probe bounds", async () => {
    // M1: Representable DB names round-trip byte-for-byte in real pg.Client
    for (const dbName of ["test", "a/b", "data:work", "a+b", "my db", "a%2Fb", "a\\b"]) {
      const fromLibpq = normalizePgConnectionString(
        `host=127.0.0.1 port=5432 user=app dbname='${dbName.replaceAll("\\", "\\\\")}'`,
      );
      expect(new pg.Client({ connectionString: fromLibpq }).database).toBe(dbName);
      const fromRewrite = rewritePgConnectionString("postgres://app@127.0.0.1:5432/postgres", {
        database: dbName,
      });
      expect(new pg.Client({ connectionString: fromRewrite }).database).toBe(dbName);
    }
    // Unrepresentable URI DB names fail closed instead of silently connecting to the wrong DB
    for (const badDb of [".", "..", "a/./b", "a/../b", "a?b", "a#b", ""]) {
      await expectInvariant(
        () =>
          rewritePgConnectionString("postgres://app@127.0.0.1:5432/postgres", { database: badDb }),
        "PGCANON_UNREPRESENTABLE_DATABASE_NAME",
      );
    }

    // M2: Compatible mode rejects out-of-range numeric & oversized varchar defaults
    const makeColSnap = (extraCols: CatalogSnapshot["columns"]): CatalogSnapshot => ({
      serverVersionNum: 180_007,
      schemas: ["public"],
      runtimeRoles: ["app_web"],
      tables: [
        {
          schema: "public",
          name: "t",
          owner: "migrator",
          rlsEnabled: true,
          rlsForced: true,
          hasPublicGrants: false,
          comment: null,
          isPartitioned: false,
        },
      ],
      partitions: [],
      views: [],
      matviews: [],
      columns: [
        {
          schema: "public",
          table: "t",
          name: "id",
          pgType: "integer",
          notNull: true,
          hasDefault: false,
          generated: false,
        },
        ...extraCols,
      ],
      policies: [],
      constraints: [],
      indexes: [],
      triggers: [],
      roles: [],
      runtimeMemberships: [],
      functions: [],
      defaultAcls: [],
      parameterAcls: [],
      privileges: { schemaCreate: {}, tablePrivs: {}, columnPrivs: {}, anyColumnPrivs: {} },
    });
    const baseRef = makeColSnap([]);
    for (const expr of ["40000::smallint", "(40000)::smallint", "40000"]) {
      const rep = diffCatalogSnapshots(
        makeColSnap([
          {
            schema: "public",
            table: "t",
            name: "s",
            pgType: "smallint",
            notNull: false,
            hasDefault: true,
            generated: false,
            defaultExpr: expr,
          },
        ]),
        baseRef,
        { mode: "compatible" },
      );
      expect(rep.ok, `Expected ${expr} on smallint to fail`).toBe(false);
      expect(rep.errors.some((e) => e.code === "INCOMPATIBLE_EXTRA_COLUMN")).toBe(true);
    }
    const validSmallint = diffCatalogSnapshots(
      makeColSnap([
        {
          schema: "public",
          table: "t",
          name: "s",
          pgType: "smallint",
          notNull: true,
          hasDefault: true,
          generated: false,
          defaultExpr: "32767::smallint",
        },
      ]),
      baseRef,
      { mode: "compatible" },
    );
    expect(validSmallint.ok, JSON.stringify(validSmallint.errors)).toBe(true);

    const badVarchar = diffCatalogSnapshots(
      makeColSnap([
        {
          schema: "public",
          table: "t",
          name: "v",
          pgType: "character varying(3)",
          notNull: false,
          hasDefault: true,
          generated: false,
          defaultExpr: "'toolong'::text",
        },
      ]),
      baseRef,
      { mode: "compatible" },
    );
    expect(badVarchar.ok).toBe(false);
    expect(badVarchar.errors.some((e) => e.code === "INCOMPATIBLE_EXTRA_COLUMN")).toBe(true);

    // M4: verifyOverlay rejects nullable implicit attempts and implicit lease_epoch
    const qOverlay = defineOverlay({
      tables: {
        jobs: { scope: { kind: "tenant" }, lifecycle: { kind: "queue", mode: "standard" } },
      },
    });
    const badQueueSnap: CatalogSnapshot = {
      ...baseRef,
      tables: [
        {
          schema: "public",
          name: "jobs",
          owner: "migrator",
          rlsEnabled: true,
          rlsForced: true,
          hasPublicGrants: false,
          comment: null,
          isPartitioned: false,
        },
      ],
      columns: [
        {
          schema: "public",
          table: "jobs",
          name: "tenant_id",
          pgType: "uuid",
          notNull: true,
          hasDefault: false,
          generated: false,
        },
        {
          schema: "public",
          table: "jobs",
          name: "id",
          pgType: "uuid",
          notNull: true,
          hasDefault: false,
          generated: false,
        },
        {
          schema: "public",
          table: "jobs",
          name: "attempts",
          pgType: "integer",
          notNull: false,
          hasDefault: false,
          generated: false,
        },
        {
          schema: "public",
          table: "jobs",
          name: "lease_epoch",
          pgType: "bigint",
          notNull: false,
          hasDefault: false,
          generated: false,
        },
      ],
    };
    const qOvReport = verifyOverlay(badQueueSnap, qOverlay);
    expect(qOvReport.ok).toBe(false);
    expect(
      qOvReport.errors.some(
        (e) => e.code === "INVALID_QUEUE_COLUMN" && e.object === "column:public.jobs.attempts",
      ),
    ).toBe(true);
    expect(
      qOvReport.errors.some(
        (e) => e.code === "INVALID_QUEUE_COLUMN" && e.object === "column:public.jobs.lease_epoch",
      ),
    ).toBe(true);

    // M6 (synthetic without provenance): never emits misleading global ALTER ROLE SET SQL
    const roleDriftNoProv = diffCatalogSnapshots(
      {
        ...baseRef,
        roles: [
          {
            name: "app_web",
            login: true,
            bypassRls: false,
            superuser: false,
            createRole: false,
            createDb: false,
            replication: false,
            settings: { statement_timeout: "750ms" },
          },
        ],
      },
      {
        ...baseRef,
        roles: [
          {
            name: "app_web",
            login: true,
            bypassRls: false,
            superuser: false,
            createRole: false,
            createDb: false,
            replication: false,
            settings: { statement_timeout: "1s" },
          },
        ],
      },
    );
    const roleDiag = roleDriftNoProv.errors.find((e) => e.code === "ROLE_SETTINGS_DRIFT");
    expect(roleDiag?.remediationSql).toContain("-- Align effective setting");
    expect(roleDiag?.remediationSql?.startsWith("ALTER ROLE")).toBe(false);

    // L1: Unified pgType validation between defineCodec and compileOverlayLock
    const ts3Codec = defineCodec<string, string>({
      name: "ts3",
      pgType: "timestamp(3) with time zone",
      sqlExpr: (c) => `${c}::text`,
      sqlJsonExpr: (c) => `${c}::text`,
      decode: (r) => r,
      decodeJson: (r) => String(r),
      encode: (v) => v,
      toWire: (v) => v,
      fromWire: (w) => String(w),
    });
    const compiled = compileOverlayLock({
      kind: "rows",
      table: "events",
      keys: [{ ts: "2026-01-01T00:00:00.000Z" }],
      keyCodecs: { ts: ts3Codec },
    });
    expect(compiled.sql).toContain("timestamp(3) with time zone");
    await expectInvariant(
      () =>
        defineCodec<string, string>({
          name: "bad_ts",
          pgType: "timestamp with time zone(3)",
          sqlExpr: (c) => c,
          sqlJsonExpr: (c) => c,
          decode: (r) => r,
          decodeJson: (r) => String(r),
          encode: (v) => v,
          toWire: (v) => v,
          fromWire: (w) => String(w),
        }),
      "PGCANON_INVALID_PG_TYPE",
    );

    // L2: PgBouncer readiness probe uses Math.min(500, remainingMs) with no 50ms upward clamp
    const pgbSrc = await readFile(
      resolve(process.cwd(), "packages/pgtest/src/pgbouncer.ts"),
      "utf8",
    );
    expect(pgbSrc).toContain("Math.min(500, remainingMs)");
    expect(pgbSrc).not.toContain("Math.max(50,");
    expect(pgbSrc).toContain("closeBudgetMs");
  });

  it("Astra M7 + Opus L2 (fs): loadSqlMigrationsFromDir follows valid .sql symlinks, rejects broken symlinks, and propagates unreadable subdirectories", async () => {
    const workDir = await mkdtemp(join(tmpdir(), "pgc-r11-mig-"));
    const sharedDir = join(workDir, "shared");
    const migDir = join(workDir, "sql");
    const unreadableSub = join(migDir, "unreadable_dir");
    try {
      await mkdir(sharedDir, { recursive: true });
      await mkdir(migDir, { recursive: true });
      await writeFile(join(migDir, "001_init.sql"), "SELECT 1;\n", "utf8");
      await writeFile(join(sharedDir, "security.sql"), "SELECT 2;\n", "utf8");
      await symlink(join(sharedDir, "security.sql"), join(migDir, "002_security.sql"));

      // Valid symlink MUST be included in order
      const loaded = await loadSqlMigrationsFromDir(migDir);
      expect(loaded.map((s) => s.name)).toEqual(["001_init.sql", "002_security.sql"]);
      expect(loaded[1]?.sql).toBe("SELECT 2;\n");

      // Broken symlink MUST fail closed
      await symlink(join(sharedDir, "nonexistent.sql"), join(migDir, "003_broken.sql"));
      await expectInvariant(
        () => loadSqlMigrationsFromDir(migDir),
        "PGCANON_UNSUPPORTED_MIGRATION_LAYOUT",
      );
      await rm(join(migDir, "003_broken.sql"));

      // Unreadable subdirectory MUST propagate error instead of returning []
      if (process.getuid?.() !== 0) {
        await mkdir(unreadableSub);
        await chmod(unreadableSub, 0o000);
        try {
          await expectInvariant(
            () => loadSqlMigrationsFromDir(migDir),
            "PGCANON_MIGRATION_DIR_UNREADABLE",
          );
        } finally {
          await chmod(unreadableSub, 0o755);
        }
      }
    } finally {
      await rm(workDir, { recursive: true, force: true });
    }
  });

  it("Astra H1 + M5 (live PG 18.7): preserves applied, replayed, CommitUnknown, and queue outcomes when release() throws, and canonicalizes initial keyed results identically to replay", async () => {
    const clone = await cloneTemplateDatabase(baseTemplate, "pgc_r11_h1_m5");
    const adminDriver = createPgDriver({ connectionString: clone.urlFor("postgres"), max: 2 });
    const webDriver = createPgDriver({
      connectionString: clone.urlFor("app_web", "pgcanon_app_web"),
      max: 2,
    });
    const rawPool = new pg.Pool({
      connectionString: clone.urlFor("app_web", "pgcanon_app_web"),
      max: 2,
    });
    rawPool.on("error", () => {});

    try {
      await adminDriver.execScript?.(`
        INSERT INTO public.tenants (id) VALUES ('${TENANT_A}');
        INSERT INTO public.users (id) VALUES ('${USER_A}');
        INSERT INTO public.tenant_members (tenant_id, user_id, role) VALUES ('${TENANT_A}', '${USER_A}', 'admin');
      `);

      // 1. Real pg.Pool synchronous 'release' listener throwing on release:
      //    initial keyed apply preserves `applied` AND canonicalizes output!
      let strandedClient: pg.PoolClient | undefined;
      rawPool.once("release", (_err, client) => {
        strandedClient = client;
        throw new Error("synthetic pg.Pool release listener failure");
      });
      const poolDriver = fromPgPool(rawPool);

      const poolReleaseErrors: unknown[] = [];
      const byteaShape = outputShape({ bytes: codecs.bytea });

      const first = await withScope(
        poolDriver,
        asTenant(TENANT_A, USER_A),
        {
          operation: "r11_h1_m5_keyed",
          output: byteaShape,
          idempotency: () => ({ key: "idem-r11-m5", canonicalInput: { op: 1 } }),
          onReleaseError: (err) => poolReleaseErrors.push(err),
        },
        async (tx) => {
          await tx.query(
            "INSERT INTO public.accounts (tenant_id, id, balance) VALUES ($1::uuid, 10, 100)",
            [TENANT_A],
          );
          return { bytes: "\\xAB", extraProp: 7 } as unknown as { readonly bytes: string };
        },
      );
      expect(first.status).toBe("applied");
      if (first.status === "applied") {
        expect(first.replayed).toBe(false);
        expect(first.value).toEqual({ bytes: "\\xab" });
        expect(Object.keys(first.value)).toEqual(["bytes"]);
      }
      expect(poolReleaseErrors).toHaveLength(1);
      // End stranded client socket directly so rawPool doesn't keep open handles in test teardown
      await (strandedClient as unknown as { end?: () => Promise<void> })?.end?.().catch(() => {});

      // Wrap webDriver with a throwing release() (after delegating cleanly to the underlying lease)
      const throwingReleaseDriver: PgDriver = {
        async connect(): Promise<PgLeasedConnection> {
          const lease = await webDriver.connect();
          return {
            query: lease.query.bind(lease),
            release(destroy?: boolean): void {
              lease.release(destroy);
              throw new Error("synthetic driver release failure");
            },
          };
        },
        query: webDriver.query.bind(webDriver),
        close: async () => {},
      };

      // 2. Replayed keyed apply: release throws, yet replayed outcome is preserved & matches initial run identically!
      const replayErrors: unknown[] = [];
      const replay = await withScope(
        throwingReleaseDriver,
        asTenant(TENANT_A, USER_A),
        {
          operation: "r11_h1_m5_keyed",
          output: byteaShape,
          idempotency: () => ({ key: "idem-r11-m5", canonicalInput: { op: 1 } }),
          onReleaseError: (err) => replayErrors.push(err),
        },
        async () => {
          expect.unreachable("Replay must not re-run callback");
        },
      );
      expect(replay.status).toBe("applied");
      if (replay.status === "applied" && first.status === "applied") {
        expect(replay.replayed).toBe(true);
        expect(replay.value).toEqual(first.value);
      }
      expect(replayErrors).toHaveLength(1);

      // 3. CommitUnknown + throwing release(): CommitUnknown is preserved (not overwritten by release exception)
      const uncertainDriver: PgDriver = {
        async connect(): Promise<PgLeasedConnection> {
          const lease = await webDriver.connect();
          return {
            async query<TRow = Record<string, unknown>>(
              sql: string,
              params?: readonly unknown[],
            ): Promise<PgQueryResult<TRow>> {
              if (sql.trim() === "COMMIT") {
                await lease.query(sql, params);
                throw Object.assign(new Error("socket dropped on COMMIT"), { code: "ECONNRESET" });
              }
              return lease.query<TRow>(sql, params);
            },
            release(destroy?: boolean): void {
              lease.release(destroy);
              throw new Error("custom driver release error");
            },
          };
        },
        query: webDriver.query.bind(webDriver),
        close: async () => {},
      };
      const cuErrors: unknown[] = [];
      const cuRes = await withScope(
        uncertainDriver,
        asTenant(TENANT_A, USER_A),
        {
          operation: "r11_h1_commit_unknown",
          maxRetries: 0,
          onReleaseError: (err) => cuErrors.push(err),
        },
        async () => "done",
      );
      expect(cuRes.status).toBe("commit_unknown");
      expect(cuErrors).toHaveLength(1);

      // 4. Queue executor with throwing release(): preserves claimed batch + calls onReleaseError
      const qDef = defineQueue({
        table: "jobs",
        primaryKey: ["tenant_id", "id"],
        columns: {
          tenant_id: codecs.uuid,
          id: codecs.uuid,
          status: codecs.text,
          available_at: codecs.timestamptz,
          attempts: codecs.integer,
          lease_epoch: codecs.bigint,
          updated_at: codecs.timestamptz,
        },
      });
      const qErrors: unknown[] = [];
      const claimed = await claimQueueBatch(throwingReleaseDriver, qDef, {
        scope: asTenant(TENANT_A, USER_A),
        limit: 5,
        leaseSeconds: 30,
        onReleaseError: (err) => qErrors.push(err),
      });
      expect(claimed.items).toEqual([]);
      expect(qErrors).toHaveLength(1);
    } finally {
      await webDriver.close();
      await adminDriver.close();
      await clone.drop();
    }
  });

  it("Astra H2 + H3 + M3 + M6 (live PG 18.7): catches disabled internal FK/UNIQUE triggers, unfinished DETACH CONCURRENTLY, identity sequence drift, and per-DB role setting provenance", async () => {
    const refClone = await cloneTemplateDatabase(baseTemplate, "pgc_r11_cat_ref");
    const liveClone = await cloneTemplateDatabase(baseTemplate, "pgc_r11_cat_live");
    const refDriver = createPgDriver({ connectionString: refClone.urlFor("postgres"), max: 2 });
    const liveDriver = createPgDriver({ connectionString: liveClone.urlFor("postgres"), max: 3 });

    try {
      // H2a: Healthy extra partition on FK-bearing partitioned table passes compatible mode cleanly
      await liveDriver.execScript?.(`
        SET ROLE migrator;
        CREATE TABLE public.orders_r1 PARTITION OF public.orders FOR VALUES IN (1);
        ALTER TABLE public.orders_r1 ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.orders_r1 FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.orders_r1 FROM PUBLIC;
        RESET ROLE;
      `);
      const healthyPart = await verifyAgainstReference(
        liveDriver,
        { kind: "driver", driver: refDriver },
        { mode: "compatible", allowSameCluster: true, checkRuntimeContract: "never" },
      );
      expect(healthyPart.ok, JSON.stringify(healthyPart.errors)).toBe(true);

      // H2b: Disabling internal triggers on extra partition fails compatible mode (CONSTRAINT_TRIGGER_DRIFT)
      await liveDriver.execScript?.("ALTER TABLE public.orders_r1 DISABLE TRIGGER ALL;");
      const disabledExtraPart = await verifyAgainstReference(
        liveDriver,
        { kind: "driver", driver: refDriver },
        { mode: "compatible", allowSameCluster: true, checkRuntimeContract: "never" },
      );
      expect(disabledExtraPart.ok).toBe(false);
      expect(disabledExtraPart.errors.some((e) => e.code === "CONSTRAINT_TRIGGER_DRIFT")).toBe(
        true,
      );
      await liveDriver.execScript?.("ALTER TABLE public.orders_r1 ENABLE TRIGGER ALL;");

      // H2c: Disabling internal RI triggers on referenced parent (tenants) AND deferrable UNIQUE (unique_items)
      await liveDriver.execScript?.(`
        ALTER TABLE public.tenants DISABLE TRIGGER ALL;
        ALTER TABLE public.unique_items DISABLE TRIGGER ALL;
      `);
      const disabledInternal = await verifyAgainstReference(
        liveDriver,
        { kind: "driver", driver: refDriver },
        { mode: "exact", allowSameCluster: true, checkRuntimeContract: "never" },
      );
      expect(disabledInternal.ok).toBe(false);
      expect(
        disabledInternal.errors.some(
          (e) =>
            e.code === "CONSTRAINT_TRIGGER_DRIFT" &&
            e.object.includes("public.unique_items.unique_items_code_uq"),
        ),
      ).toBe(true);
      expect(
        disabledInternal.errors.some(
          (e) => e.code === "CONSTRAINT_TRIGGER_DRIFT" && e.message.includes("on public.tenants"),
        ),
      ).toBe(true);
      await liveDriver.execScript?.(`
        ALTER TABLE public.tenants ENABLE TRIGGER ALL;
        ALTER TABLE public.unique_items ENABLE TRIGGER ALL;
      `);

      // H3: Real PG 18.7 interrupted DETACH PARTITION CONCURRENTLY leaves inhdetachpending = true!
      const blocker = await liveDriver.connect();
      const detacher = await liveDriver.connect();
      try {
        await blocker.query("BEGIN ISOLATION LEVEL REPEATABLE READ");
        await blocker.query("SELECT 1 FROM public.detach_events");
        await detacher.query("SET statement_timeout = '150ms'");
        await expect(
          detacher.query(
            "ALTER TABLE public.detach_events DETACH PARTITION public.detach_events_r1 CONCURRENTLY",
          ),
        ).rejects.toThrow();
        await blocker.query("ROLLBACK");
      } finally {
        blocker.release(true);
        detacher.release(true);
      }
      const pendingCheck = await liveDriver.query<{ readonly p: string }>(
        `SELECT i.inhdetachpending::text AS p
           FROM pg_catalog.pg_inherits i
           JOIN pg_catalog.pg_class c ON c.oid = i.inhrelid
          WHERE c.relname = 'detach_events_r1'`,
      );
      expect(pendingCheck.rows[0]?.p).toBe("true");

      const detachReport = await verifyAgainstReference(
        liveDriver,
        { kind: "driver", driver: refDriver },
        { mode: "exact", allowSameCluster: true, checkRuntimeContract: "never" },
      );
      expect(detachReport.ok).toBe(false);
      expect(
        detachReport.errors.some(
          (e) =>
            e.code === "PARTITION_DETACH_PENDING" &&
            e.object === "partition:public.detach_events_r1",
        ),
      ).toBe(true);
      await liveDriver.execScript?.(`
        SET ROLE migrator;
        ALTER TABLE public.detach_events DETACH PARTITION public.detach_events_r1 FINALIZE;
        ALTER TABLE public.detach_events ATTACH PARTITION public.detach_events_r1 FOR VALUES IN (1);
        ALTER TABLE public.detach_events_r1 DROP CONSTRAINT IF EXISTS detach_events_r1_region_check;
        DROP TABLE public.orders_r1;
        RESET ROLE;
      `);

      // M3: Advancing mutable last_value on id_items MUST NOT drift, whereas altering MAXVALUE MUST fail
      await liveDriver.execScript?.(
        "INSERT INTO public.id_items (label) VALUES ('row1'), ('row2');",
      );
      const afterInsert = await verifyAgainstReference(
        liveDriver,
        { kind: "driver", driver: refDriver },
        { mode: "exact", allowSameCluster: true, checkRuntimeContract: "never" },
      );
      expect(afterInsert.ok, JSON.stringify(afterInsert.errors)).toBe(true);

      await liveDriver.execScript?.(`
        SET ROLE migrator;
        ALTER TABLE public.id_items ALTER COLUMN id SET MAXVALUE 5 SET INCREMENT BY 2;
        RESET ROLE;
      `);
      const idSeqDrift = await verifyAgainstReference(
        liveDriver,
        { kind: "driver", driver: refDriver },
        { mode: "exact", allowSameCluster: true, checkRuntimeContract: "never" },
      );
      expect(idSeqDrift.ok).toBe(false);
      expect(
        idSeqDrift.errors.some(
          (e) => e.code === "COLUMN_IDENTITY_DRIFT" && e.object === "column:public.id_items.id",
        ),
      ).toBe(true);

      // M6: Per-database role override produces exact IN DATABASE remediation in both diff & runtime contract
      const m6Conn = await liveDriver.connect();
      try {
        await m6Conn.query("BEGIN");
        await m6Conn.query(
          `ALTER ROLE app_web IN DATABASE "${liveClone.dbName}" SET statement_timeout = '750ms'`,
        );
        const contract = await verifyRuntimeContract(m6Conn, {
          allowNonRepeatableSnapshot: true,
        });
        const contractDiag = contract.diagnostics.find(
          (d) => d.code === "KERNEL_ROLE_SETTING" && d.object === "role:app_web.statement_timeout",
        );
        expect(contractDiag?.remediationSql).toContain(
          `ALTER ROLE app_web IN DATABASE "${liveClone.dbName}" RESET statement_timeout;`,
        );

        const liveSnap = await introspectCatalogRaw(m6Conn, { allowNonRepeatableSnapshot: true });
        const refSnap = await introspectCatalogRaw(refDriver);
        const diffM6 = diffCatalogSnapshots(liveSnap, refSnap);
        const diffDiag = diffM6.errors.find(
          (d) => d.code === "ROLE_SETTINGS_DRIFT" && d.object === "role:app_web.statement_timeout",
        );
        expect(diffDiag?.remediationSql).toContain(
          `ALTER ROLE "app_web" IN DATABASE "${liveClone.dbName}" RESET "statement_timeout";`,
        );
        await m6Conn.query("ROLLBACK");
      } finally {
        m6Conn.release();
      }
    } finally {
      await liveDriver.close();
      await refDriver.close();
      await liveClone.drop();
      await refClone.drop();
    }
  });

  it("Opus M1 + L1 (live PG 18.7): ALTER EXTENSION ADD cannot hide tables/partitions/functions, and child-side ignore flags cannot hide attached partitions or INHERITS children", async () => {
    const refClone = await cloneTemplateDatabase(baseTemplate, "pgc_r11_ext_ref");
    const liveClone = await cloneTemplateDatabase(baseTemplate, "pgc_r11_ext_live");
    const refDriver = createPgDriver({ connectionString: refClone.urlFor("postgres"), max: 2 });
    const liveDriver = createPgDriver({ connectionString: liveClone.urlFor("postgres"), max: 2 });

    try {
      // Opus M1: Attach an INHERITS child, an unprotected partition, and an extra function to plpgsql!
      await liveDriver.execScript?.(`
        CREATE TABLE public.accounts_ext_child () INHERITS (public.accounts);
        CREATE TABLE public.orders_ext_part PARTITION OF public.orders FOR VALUES IN (99);
        GRANT ALL ON TABLE public.orders_ext_part TO app_web;
        CREATE FUNCTION public.ext_hidden_fn() RETURNS integer LANGUAGE sql AS $$ SELECT 1 $$;
        ALTER EXTENSION plpgsql ADD TABLE public.accounts_ext_child;
        ALTER EXTENSION plpgsql ADD TABLE public.orders_ext_part;
        ALTER EXTENSION plpgsql ADD FUNCTION public.ext_hidden_fn();
      `);

      for (const mode of ["exact", "compatible"] as const) {
        const extReport = await verifyAgainstReference(
          liveDriver,
          { kind: "driver", driver: refDriver },
          { mode, allowSameCluster: true, checkRuntimeContract: "never" },
        );
        expect(extReport.ok).toBe(false);
        const codes = new Set(extReport.errors.map((e) => e.code));
        expect(codes.has("EXTRA_EXTENSION_MEMBER")).toBe(true);
        expect(
          extReport.errors.filter((e) => e.code === "EXTRA_EXTENSION_MEMBER").map((e) => e.object),
        ).toContain("extension:plpgsql:function:public.ext_hidden_fn()");
        expect(codes.has("INCOMPATIBLE_EXTRA_INHERITANCE_CHILD")).toBe(true);
        expect(codes.has("EXTRA_UNPROTECTED_PARTITION")).toBe(true);
      }

      // Clean up M1 objects
      await liveDriver.execScript?.(`
        ALTER EXTENSION plpgsql DROP TABLE public.accounts_ext_child;
        ALTER EXTENSION plpgsql DROP TABLE public.orders_ext_part;
        ALTER EXTENSION plpgsql DROP FUNCTION public.ext_hidden_fn();
        DROP TABLE public.accounts_ext_child;
        DROP TABLE public.orders_ext_part;
        DROP FUNCTION public.ext_hidden_fn();
      `);

      // Opus L1: Child-side --ignore-schema / --ignore-table MUST NOT hide attached partitions or INHERITS children
      await liveDriver.execScript?.(`
        CREATE SCHEMA staging AUTHORIZATION migrator;
        SET ROLE migrator;
        CREATE TABLE staging.unattached_scratch (id int);
        CREATE TABLE staging.orders_s9 PARTITION OF public.orders FOR VALUES IN (9);
        GRANT ALL ON TABLE staging.orders_s9 TO app_web;
        ALTER TABLE public.acct_import INHERIT public.accounts;
        RESET ROLE;
      `);

      const ignReport = await verifyAgainstReference(
        liveDriver,
        { kind: "driver", driver: refDriver },
        {
          mode: "compatible",
          ignoreSchemas: ["staging"],
          ignoreTables: ["public.acct_import"],
          allowSameCluster: true,
          checkRuntimeContract: "never",
        },
      );
      expect(ignReport.ok).toBe(false);
      expect(
        ignReport.errors.some(
          (e) =>
            e.code === "EXTRA_UNPROTECTED_PARTITION" && e.object === "partition:staging.orders_s9",
        ),
      ).toBe(true);
      expect(
        ignReport.errors.some(
          (e) => e.code === "TABLE_INHERITANCE_DRIFT" && e.object === "table:public.acct_import",
        ),
      ).toBe(true);
      // Unattached staging table MUST still remain ignored
      expect(
        ignReport.diagnostics.some((d) => d.object === "table:staging.unattached_scratch"),
      ).toBe(false);
    } finally {
      await liveDriver.close();
      await refDriver.close();
      await liveClone.drop();
      await refClone.drop();
    }
  });
});
