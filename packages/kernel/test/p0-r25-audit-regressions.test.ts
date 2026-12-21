/**
 * Round 25 pre-publish audit regression tests (live PostgreSQL 18.7):
 * - Astra H1: `createTxRunner` snapshots options via exhaustive direct property access
 *   (preserving inherited class getters/methods like `get preview()` and prototype
 *   `idempotency(ctx)` on both `withScope` and queue helpers).
 * - Astra H2: `isCommitOutcomeUnknownError` / `classifyDispatchedCommitError` walk the
 *   entire `.cause` chain for `40003` / `08xxx` / `57P01-03` BEFORE selecting any outer
 *   SQLSTATE (`40001` or `DBERR`) so wrapped `40003` never misclassifies as rollback.
 * - Astra H3: Standard AND coalescing prunable queues require non-repeating `uuid`
 *   (`pg_catalog.uuidv7()`) `leaseEpochColumn` across `queueFromOverlay` and `verifyOverlay`
 *   (`UNSAFE_QUEUE_PRUNING` / `UNSAFE_COALESCING_QUEUE_PRUNING`), defeating live prune+recreate ABA.
 * - Astra H4: `prepareTemplateDatabase` and `cloneTemplateDatabase` snapshot caller-owned
 *   options synchronously before the first `await` so concurrent reuse/mutation cannot
 *   flip `replaceExisting` or swap `adminUrl` mid-flight.
 * - Astra M1 & M2: Descriptor-bound queue columns reject conflicting per-call overrides
 *   (`PGCANON_QUEUE_OPTION_CONFLICT`), and `validateQueueColumnRoleDisjointness` rejects
 *   overlap between `primaryKey` and mutated lifecycle/lease columns.
 * - Astra M3 & Opus L1: Extra non-cycling `IDENTITY` sequences require live `(lastValue, isCalled)`
 *   capacity evidence; `STORAGE PLAIN` models 4-byte aligned varlena headers so `compatible`
 *   mode catches schemas that fail live PostgreSQL `COPY`.
 * - Astra M4: `outputShape` / `shape.object` preserve own enumerable `"__proto__"` fields
 *   across `fields`, `toWire`, `fromWire`, and `decodeRow` without prototype leakage.
 * - Astra M5 & L1: `emitKernelBootstrapSql` and `emitTenantEntrySql` accept mixed-case
 *   qualified tables (`"Business"."Users"`) and qualify PL/pgSQL parameter references so
 *   custom columns named `p_user_id` / `p_tenant_id` execute cleanly without `42702`.
 */

import { execFile as execFileCb } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { promisify } from "node:util";
import {
  asSystem,
  asTenant,
  asUser,
  codecs,
  createPgDriver,
  isCommitOutcomeUnknownError,
  isPgCanonCommitUnknownError,
  isPgCanonInvariantError,
  nullableField,
  outputShape,
  type PgDriver,
  type PgLeasedConnection,
  type PgQueryResult,
  shape,
} from "@pgcanon/core";
import {
  cloneTemplateDatabase,
  type PrepareTemplateOptions,
  prepareTemplateDatabase,
  type TemplateDatabaseHandle,
} from "@pgcanon/pgtest";
import {
  claimQueueBatch,
  completeCoalescingItem,
  completeQueueItem,
  createTxRunner,
  defineQueue,
  queueFromOverlay,
  withScope,
} from "@pgcanon/tx";
import {
  type CatalogSnapshot,
  defineOverlay,
  diffCatalogSnapshots,
  emitKernelBootstrapSql,
  emitTenantEntrySql,
  introspectCatalogRaw,
  verifyOverlay,
} from "@pgcanon/verify";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";

const execFile = promisify(execFileCb);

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

const TENANT_ID = "01950000-0000-7000-8000-0000000000a1";
const USER_ID = "01950000-0000-7000-8000-0000000000b1";
const ACTOR_ID = "01950000-0000-7000-8000-0000000000c1";
const JOB_ID = "01950000-0000-7000-8000-0000000000d1";

function pgErr(code: string, message: string, cause?: unknown): Error & { readonly code: string } {
  const err = new Error(message, cause !== undefined ? { cause } : undefined) as Error & {
    code: string;
  };
  err.code = code;
  return err;
}

function findPsqlPath(): string {
  const candidates = [
    process.env["PG18_BIN_DIR"] ?? "",
    "/opt/homebrew/opt/postgresql@18/bin",
    "/usr/local/opt/postgresql@18/bin",
    "/usr/lib/postgresql/18/bin",
  ];
  for (const dir of candidates) {
    if (dir !== "" && existsSync(join(dir, "psql"))) {
      return join(dir, "psql");
    }
  }
  return "psql";
}

function makeCommitFailDriver(errorToThrow: Error): {
  readonly driver: PgDriver;
  readonly destroyed: boolean[];
  readonly beginCount: () => number;
} {
  const destroyed: boolean[] = [];
  let begins = 0;
  const driver: PgDriver = {
    async connect(): Promise<PgLeasedConnection> {
      return {
        async query<TRow = Record<string, unknown>>(
          sql: string,
          params?: readonly unknown[],
        ): Promise<PgQueryResult<TRow>> {
          if (sql.includes("BEGIN ISOLATION LEVEL")) {
            begins += 1;
            return { rows: [], rowCount: 0, command: "BEGIN" };
          }
          if (sql.includes("issue_system_audit")) {
            return {
              rows: [{ audit_id: "01950000-0000-7000-8000-000000000999", proof: "sig" }] as TRow[],
              rowCount: 1,
              command: "SELECT",
            };
          }
          if (sql.includes("attach_system_audit")) {
            return {
              rows: [
                {
                  now_utc: "2026-01-01T00:00:00.000000Z",
                  tenant_id: params?.[0],
                  actor: params?.[1],
                  audit_id: params?.[2],
                },
              ] as TRow[],
              rowCount: 1,
              command: "SELECT",
            };
          }
          if (sql.trim() === "COMMIT") {
            throw errorToThrow;
          }
          return { rows: [], rowCount: 0, command: "OK" };
        },
        release(destroy?: boolean) {
          destroyed.push(destroy === true);
        },
      };
    },
    async query() {
      return { rows: [], rowCount: 0, command: "OK" };
    },
    async close() {},
  };
  return { driver, destroyed, beginCount: () => begins };
}

describe("P0 Round 25 pre-publish audit regressions (live PG 18.7)", () => {
  let template: TemplateDatabaseHandle;
  let adminUrl: string;

  beforeAll(async () => {
    const cfg = inject("pgTestConfig");
    adminUrl = cfg.adminUrl;
    template = await prepareTemplateDatabase({
      adminUrl,
      templateName: `pgcanon_tpl_r25_${process.pid}`,
      migratorPassword: "pgcanon_migrator",
      connectRoles: ["migrator", "app_web", "app_worker"],
      migrations: [
        {
          name: "0001_bootstrap_base.sql",
          sql: emitKernelBootstrapSql({
            includeSystemTables: false,
            passwords: {
              migrator: "pgcanon_migrator",
              appWeb: "pgcanon_app_web",
              appWorker: "pgcanon_app_worker",
            },
          }),
          runAs: "admin",
        },
        {
          name: "0002_domain_schema.sql",
          sql: `
            CREATE SCHEMA "Business" AUTHORIZATION migrator;
            GRANT USAGE ON SCHEMA "Business" TO app_web, app_worker;

            SET ROLE migrator;

            -- Astra M5 & L1: mixed-case schema/tables + custom column names colliding with PL/pgSQL params
            CREATE TABLE "Business"."Tenants" (
              id uuid PRIMARY KEY DEFAULT pg_catalog.uuidv7(),
              p_tenant_id uuid,
              name text NOT NULL
            );
            CREATE TABLE "Business"."Users" (
              p_user_id uuid PRIMARY KEY DEFAULT pg_catalog.uuidv7(),
              email text NOT NULL
            );
            CREATE TABLE "Business"."Members" (
              p_tenant_id uuid NOT NULL REFERENCES "Business"."Tenants"(id) ON DELETE RESTRICT,
              p_user_id uuid NOT NULL REFERENCES "Business"."Users"(p_user_id) ON DELETE RESTRICT,
              role text NOT NULL,
              PRIMARY KEY (p_tenant_id, p_user_id)
            );
            CREATE TABLE "Business"."Actors" (
              id uuid PRIMARY KEY DEFAULT pg_catalog.uuidv7(),
              p_actor_id uuid,
              handle text NOT NULL
            );

            CREATE TABLE public.notes (
              tenant_id uuid NOT NULL REFERENCES "Business"."Tenants"(id) ON DELETE RESTRICT,
              id uuid NOT NULL DEFAULT pg_catalog.uuidv7(),
              body text NOT NULL,
              PRIMARY KEY (tenant_id, id)
            );

            -- Astra H3: prunable standard queue WITH uuid uuidv7() lease_epoch vs WITHOUT
            CREATE TABLE public.std_uuid_q (
              tenant_id uuid NOT NULL REFERENCES "Business"."Tenants"(id) ON DELETE RESTRICT,
              id uuid NOT NULL,
              payload text NOT NULL,
              status text NOT NULL DEFAULT 'pending',
              attempts integer NOT NULL DEFAULT 0,
              lease_epoch uuid,
              available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
              delivered_at timestamptz,
              updated_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
              PRIMARY KEY (tenant_id, id)
            );
            CREATE TABLE public.std_attempts_only_q (
              tenant_id uuid NOT NULL REFERENCES "Business"."Tenants"(id) ON DELETE RESTRICT,
              id uuid NOT NULL,
              payload text NOT NULL,
              status text NOT NULL DEFAULT 'pending',
              attempts integer NOT NULL DEFAULT 0,
              available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
              delivered_at timestamptz,
              updated_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
              PRIMARY KEY (tenant_id, id)
            );
            CREATE TABLE public.std_cascade_q (
              tenant_id uuid NOT NULL REFERENCES "Business"."Tenants"(id) ON DELETE CASCADE,
              id uuid NOT NULL,
              status text NOT NULL DEFAULT 'pending',
              attempts integer NOT NULL DEFAULT 0,
              available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
              PRIMARY KEY (tenant_id, id)
            );

            REVOKE ALL ON TABLE
              "Business"."Tenants",
              "Business"."Users",
              "Business"."Members",
              "Business"."Actors",
              public.notes,
              public.std_uuid_q,
              public.std_attempts_only_q,
              public.std_cascade_q
            FROM PUBLIC;

            GRANT SELECT, INSERT ON TABLE public.notes TO app_web;
            GRANT SELECT, UPDATE (status, attempts, lease_epoch, available_at, delivered_at, updated_at)
              ON TABLE public.std_uuid_q TO app_worker;
            GRANT SELECT, UPDATE (status, attempts, available_at, delivered_at, updated_at)
              ON TABLE public.std_attempts_only_q TO app_worker;
            GRANT SELECT, DELETE ON TABLE public.std_attempts_only_q TO retention_owner;
            GRANT SELECT, UPDATE (status, attempts, available_at)
              ON TABLE public.std_cascade_q TO app_worker;

            ALTER TABLE "Business"."Tenants" ENABLE ROW LEVEL SECURITY;
            ALTER TABLE "Business"."Tenants" FORCE ROW LEVEL SECURITY;
            ALTER TABLE "Business"."Users" ENABLE ROW LEVEL SECURITY;
            ALTER TABLE "Business"."Users" FORCE ROW LEVEL SECURITY;
            ALTER TABLE "Business"."Members" ENABLE ROW LEVEL SECURITY;
            ALTER TABLE "Business"."Members" FORCE ROW LEVEL SECURITY;
            ALTER TABLE "Business"."Actors" ENABLE ROW LEVEL SECURITY;
            ALTER TABLE "Business"."Actors" FORCE ROW LEVEL SECURITY;

            ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.notes FORCE ROW LEVEL SECURITY;
            CREATE POLICY notes_web_allow ON public.notes
              AS PERMISSIVE FOR ALL TO app_web
              USING (tenant_id = (SELECT app.current_tenant_id()))
              WITH CHECK (tenant_id = (SELECT app.current_tenant_id()));
            CREATE POLICY notes_web_ceil ON public.notes
              AS RESTRICTIVE FOR ALL TO app_web
              USING ((SELECT app.web_scope_proven()) AND (SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id()))
              WITH CHECK ((SELECT app.web_scope_proven()) AND (SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id()));

            ALTER TABLE public.std_uuid_q ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.std_uuid_q FORCE ROW LEVEL SECURITY;
            CREATE POLICY std_uuid_q_worker_allow ON public.std_uuid_q
              AS PERMISSIVE FOR ALL TO app_worker
              USING (tenant_id = (SELECT app.current_tenant_id()))
              WITH CHECK (tenant_id = (SELECT app.current_tenant_id()));
            CREATE POLICY std_uuid_q_worker_ceil ON public.std_uuid_q
              AS RESTRICTIVE FOR ALL TO app_worker
              USING ((SELECT app.scope_kind()) = 'system' AND tenant_id = (SELECT app.current_tenant_id()) AND (SELECT app.system_entry_proven()))
              WITH CHECK ((SELECT app.scope_kind()) = 'system' AND tenant_id = (SELECT app.current_tenant_id()) AND (SELECT app.system_entry_proven()));

            ALTER TABLE public.std_attempts_only_q ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.std_attempts_only_q FORCE ROW LEVEL SECURITY;
            CREATE POLICY std_att_worker_allow ON public.std_attempts_only_q
              AS PERMISSIVE FOR ALL TO app_worker
              USING (tenant_id = (SELECT app.current_tenant_id()))
              WITH CHECK (tenant_id = (SELECT app.current_tenant_id()));
            CREATE POLICY std_att_worker_ceil ON public.std_attempts_only_q
              AS RESTRICTIVE FOR ALL TO app_worker
              USING ((SELECT app.scope_kind()) = 'system' AND tenant_id = (SELECT app.current_tenant_id()) AND (SELECT app.system_entry_proven()))
              WITH CHECK ((SELECT app.scope_kind()) = 'system' AND tenant_id = (SELECT app.current_tenant_id()) AND (SELECT app.system_entry_proven()));

            ALTER TABLE public.std_cascade_q ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.std_cascade_q FORCE ROW LEVEL SECURITY;
            CREATE POLICY std_cas_worker_allow ON public.std_cascade_q
              AS PERMISSIVE FOR ALL TO app_worker
              USING (tenant_id = (SELECT app.current_tenant_id()))
              WITH CHECK (tenant_id = (SELECT app.current_tenant_id()));
            CREATE POLICY std_cas_worker_ceil ON public.std_cascade_q
              AS RESTRICTIVE FOR ALL TO app_worker
              USING ((SELECT app.scope_kind()) = 'system' AND tenant_id = (SELECT app.current_tenant_id()) AND (SELECT app.system_entry_proven()))
              WITH CHECK ((SELECT app.scope_kind()) = 'system' AND tenant_id = (SELECT app.current_tenant_id()) AND (SELECT app.system_entry_proven()));

            RESET ROLE;
          `,
          runAs: "admin",
        },
        {
          name: "0003_bootstrap_system_tables_mixed_case.sql",
          sql: emitKernelBootstrapSql({
            tenantsTable: "Business.Tenants",
            actorsTable: "Business.Actors",
            includeSystemTables: true,
            createRoles: false,
            pinRoleSettings: false,
          }),
          runAs: "admin",
        },
        {
          name: "0004_tenant_entry_mixed_case_colliding_cols.sql",
          sql: emitTenantEntrySql({
            tenantsTable: "Business.Tenants",
            usersTable: "Business.Users",
            userIdColumn: "p_user_id",
            membersTable: "Business.Members",
            memberTenantIdColumn: "p_tenant_id",
            memberUserIdColumn: "p_user_id",
            actorsTable: "Business.Actors",
          }),
          runAs: "admin",
        },
      ],
    });
  }, 60_000);

  afterAll(async () => {
    if (template !== undefined) {
      await template.drop().catch(() => {});
    }
  });

  it("Astra H2, M1, M2, M4 (pure & driver-level): wrapped 40003 CommitUnknown, queue descriptor binding & PK disjointness, and __proto__ outputShape preservation", async () => {
    // 1. Astra H2: wrapped 40003 inside SQLSTATE-bearing outer wrappers (`40001`, `DBERR`)
    //    ALWAYS classifies as `commit_unknown`, poisons connection, and NEVER retries unkeyed ops!
    const wrappedIn40001 = pgErr("40001", "driver serialized wrapper", pgErr("40003", "unknown"));
    const wrappedInDberr = pgErr("DBERR", "custom wrapper", pgErr("40003", "unknown"));
    const plain40001 = pgErr("40001", "plain serialization failure");

    expect(isCommitOutcomeUnknownError(wrappedIn40001)).toBe(true);
    expect(isCommitOutcomeUnknownError(wrappedInDberr)).toBe(true);
    expect(isCommitOutcomeUnknownError(plain40001)).toBe(false);

    // Control: plain 40001 on COMMIT is still a definitive rollback (Contended, NOT CommitUnknown)
    const plainMock = makeCommitFailDriver(plain40001);
    const plainRes = await withScope(
      plainMock.driver,
      asSystem("r25-worker").forTenant(TENANT_ID, "r25_h2_plain"),
      { operation: "r25.h2_plain_40001", maxRetries: 0 },
      async () => "ok",
    );
    expect(plainRes.status).toBe("rejected");
    if (plainRes.status === "rejected") {
      expect(plainRes.reason.kind).toBe("Contended");
    }
    expect(plainMock.destroyed[plainMock.destroyed.length - 1]).toBe(false);

    for (const err of [wrappedIn40001, wrappedInDberr]) {
      const mock = makeCommitFailDriver(err);
      const res = await withScope(
        mock.driver,
        asSystem("r25-worker").forTenant(TENANT_ID, "r25_h2"),
        { operation: "r25.h2_unkeyed", maxRetries: 3 },
        async () => "ok",
      );
      expect(res.status).toBe("rejected");
      if (res.status === "rejected") {
        expect(res.reason.kind).toBe("CommitUnknown");
      }
      // Must NEVER retry an unkeyed operation after ambiguous COMMIT!
      expect(mock.beginCount()).toBe(1);
      expect(mock.destroyed[mock.destroyed.length - 1]).toBe(true);

      const qDesc = defineQueue({
        table: "public.std_uuid_q",
        primaryKey: ["tenant_id", "id"],
        columns: {
          tenant_id: codecs.uuid,
          id: codecs.uuid,
          status: codecs.text,
          available_at: codecs.timestamptz,
          attempts: codecs.integer,
          lease_epoch: nullableField(codecs.uuid),
        },
      });
      const qMock = makeCommitFailDriver(err);
      await expect(
        completeQueueItem(qMock.driver, qDesc, {
          scope: asSystem("r25-worker").forTenant(TENANT_ID, "r25_h2_q"),
          key: { tenant_id: TENANT_ID, id: JOB_ID },
          outcome: "delivered",
          expectedLeaseEpoch: JOB_ID,
        }),
      ).rejects.toSatisfy(
        (e: unknown) => isPgCanonCommitUnknownError(e) && e.code === "PGCANON_COMMIT_UNKNOWN",
      );
      expect(qMock.destroyed[qMock.destroyed.length - 1]).toBe(true);
    }

    // 2. Astra M1: conflicting per-call leaseEpochColumn / attemptedRevColumn override rejected!
    const dualLeaseQueue = defineQueue({
      table: "public.std_uuid_q",
      primaryKey: ["tenant_id", "id"],
      leaseEpochColumn: "lease_epoch",
      columns: {
        tenant_id: codecs.uuid,
        id: codecs.uuid,
        status: codecs.text,
        available_at: codecs.timestamptz,
        attempts: codecs.integer,
        lease_epoch: nullableField(codecs.uuid),
        alt_lease_epoch: nullableField(codecs.uuid),
      },
    });
    const unusedDriver: PgDriver = {
      async connect() {
        throw new Error("should not connect");
      },
      async query() {
        throw new Error("should not query");
      },
      async close() {},
    };
    await expect(
      claimQueueBatch(unusedDriver, dualLeaseQueue, {
        scope: asSystem("r25-m1"),
        limit: 1,
        leaseSeconds: 30,
        leaseEpochColumn: "alt_lease_epoch",
      }),
    ).rejects.toSatisfy(
      (e: unknown) => isPgCanonInvariantError(e) && e.code === "PGCANON_QUEUE_OPTION_CONFLICT",
    );
    await expect(
      completeQueueItem(unusedDriver, dualLeaseQueue, {
        scope: asSystem("r25-m1"),
        key: { tenant_id: TENANT_ID, id: JOB_ID },
        outcome: "delivered",
        leaseEpochColumn: "alt_lease_epoch",
        expectedLeaseEpoch: JOB_ID,
      }),
    ).rejects.toSatisfy(
      (e: unknown) => isPgCanonInvariantError(e) && e.code === "PGCANON_QUEUE_OPTION_CONFLICT",
    );

    const coalDualLease = defineQueue({
      table: "public.coal_q",
      primaryKey: ["tenant_id", "id"],
      mode: "coalescing",
      revColumn: "dirty_rev",
      leaseEpochColumn: "lease_epoch",
      columns: {
        tenant_id: codecs.uuid,
        id: codecs.uuid,
        status: codecs.text,
        available_at: codecs.timestamptz,
        dirty_rev: codecs.bigint,
        lease_epoch: nullableField(codecs.uuid),
        alt_lease_epoch: nullableField(codecs.uuid),
      },
    });
    await expect(
      completeCoalescingItem(unusedDriver, coalDualLease, {
        scope: asSystem("r25-m1"),
        key: { tenant_id: TENANT_ID, id: JOB_ID },
        claimedRev: 1n,
        leaseEpochColumn: "alt_lease_epoch",
        expectedLeaseEpoch: JOB_ID,
      }),
    ).rejects.toSatisfy(
      (e: unknown) => isPgCanonInvariantError(e) && e.code === "PGCANON_QUEUE_OPTION_CONFLICT",
    );

    // 3. Astra M2: primaryKey overlapping mutated lease/lifecycle columns fails closed!
    expect(() =>
      defineQueue({
        table: "public.pk_lease_overlap",
        primaryKey: ["id"],
        leaseEpochColumn: "id",
        columns: {
          id: codecs.uuid,
          status: codecs.text,
          available_at: codecs.timestamptz,
        },
      }),
    ).toThrowError(expect.objectContaining({ code: "PGCANON_INVALID_QUEUE_SPEC" }));

    expect(() =>
      defineOverlay({
        tables: {
          pk_lease_overlap: {
            scope: { kind: "sink" },
            primaryKey: ["id"],
            lifecycle: { kind: "queue", mode: "standard", leaseEpochColumn: "id" },
          },
        },
      }),
    ).toThrowError(expect.objectContaining({ code: "PGCANON_INVALID_QUEUE_SPEC" }));

    // 4. Astra M4: own enumerable `__proto__` field survives fields/toWire/fromWire/decodeRow & nested shape.object!
    const protoKey = "__proto__";
    const protoFieldSpec = Object.fromEntries([
      [protoKey, codecs.text],
      ["label", codecs.text],
    ]) as { readonly [key: string]: typeof codecs.text };
    const flatShape = outputShape(protoFieldSpec);
    expect(Object.hasOwn(flatShape.fields, protoKey)).toBe(true);
    expect(Object.hasOwn(flatShape.fields, "label")).toBe(true);

    const flatVal = Object.fromEntries([
      [protoKey, "custom-proto-value"],
      ["label", "ok"],
    ]);
    const flatWire = flatShape.toWire(flatVal);
    expect(Object.hasOwn(flatWire, protoKey)).toBe(true);
    expect(flatWire[protoKey]).toBe("custom-proto-value");
    expect(flatWire["label"]).toBe("ok");

    const parsedWire: unknown = JSON.parse(JSON.stringify(flatWire));
    const replayed = flatShape.fromWire(parsedWire);
    expect(Object.hasOwn(replayed, protoKey)).toBe(true);
    expect(replayed[protoKey]).toBe("custom-proto-value");

    const decodedRow = flatShape.decodeRow(
      Object.fromEntries([
        [protoKey, "row-proto-value"],
        ["label", "row-ok"],
      ]),
    );
    expect(Object.hasOwn(decodedRow, protoKey)).toBe(true);
    expect(decodedRow[protoKey]).toBe("row-proto-value");

    // Nested shape.object also preserves `__proto__` cleanly and refuses inherited prototype reads!
    const nestedCodec = shape.object(protoFieldSpec);
    const nestedWire = nestedCodec.toWire(flatVal);
    expect(Object.hasOwn(nestedWire, protoKey)).toBe(true);
    expect(nestedCodec.fromWire(JSON.parse(JSON.stringify(nestedWire)))[protoKey]).toBe(
      "custom-proto-value",
    );

    const toStringShape = outputShape({ toString: codecs.text });
    expect(() => toStringShape.fromWire({})).toThrowError(
      expect.objectContaining({ code: "PGCANON_WIRE_NULL" }),
    );
  });

  it("Astra H1, H3, M5 & L1 (live PG 18.7): createTxRunner prototype getters/methods, mixed-case + colliding-param tenant entry, and prunable standard queue uuidv7 ABA immunity", async () => {
    const clone = await cloneTemplateDatabase(template, `pgc_r25_live_${process.pid}`);
    const admin = createPgDriver({ connectionString: clone.urlFor("postgres"), max: 4 });
    const web = createPgDriver({
      connectionString: clone.urlFor("app_web", "pgcanon_app_web"),
      max: 4,
    });
    const worker = createPgDriver({
      connectionString: clone.urlFor("app_worker", "pgcanon_app_worker"),
      max: 4,
    });
    try {
      // Seed mixed-case Business tables with colliding column names (`p_tenant_id`, `p_user_id`)!
      await admin.query(
        `INSERT INTO "Business"."Tenants" (id, p_tenant_id, name) VALUES ($1::uuid, NULL, 'Acme')`,
        [TENANT_ID],
      );
      await admin.query(
        `INSERT INTO "Business"."Users" (p_user_id, email) VALUES ($1::uuid, 'alice@acme.test')`,
        [USER_ID],
      );
      await admin.query(
        `INSERT INTO "Business"."Members" (p_tenant_id, p_user_id, role) VALUES ($1::uuid, $2::uuid, 'owner')`,
        [TENANT_ID, USER_ID],
      );
      await admin.query(
        `INSERT INTO "Business"."Actors" (id, p_actor_id, handle) VALUES ($1::uuid, NULL, 'hero')`,
        [ACTOR_ID],
      );

      // 1. Astra M5 & L1 live proof: enter_user, enter_tenant_user, enter_actor, issue_system_audit
      //    all succeed with ZERO 42702 ambiguity errors on `"Business"."*"` + `p_user_id`/`p_tenant_id`!
      const userCheck = await withScope(
        web,
        asUser(USER_ID),
        { operation: "r25.enter_user_colliding", accessMode: "READ ONLY" },
        async (tx) => tx.runtime.userId,
      );
      expect(userCheck.status).toBe("applied");
      if (userCheck.status === "applied") {
        expect(userCheck.value).toBe(USER_ID);
      }

      const tenantCheck = await withScope(
        web,
        asTenant(TENANT_ID, USER_ID),
        { operation: "r25.enter_tenant_colliding", accessMode: "READ ONLY" },
        async (tx) => tx.actorRole,
      );
      expect(tenantCheck.status).toBe("applied");
      if (tenantCheck.status === "applied") {
        expect(tenantCheck.value).toBe("owner");
      }

      // 2. Astra H1 live proof: createTxRunner preserves prototype getters (`preview`) & methods (`idempotency`)!
      const runner = createTxRunner(web);
      class PreviewOptions {
        readonly operation = "r25.runner_preview_getter";
        get preview(): boolean {
          return true;
        }
      }
      const previewRes = await runner.withScope(
        asTenant(TENANT_ID, USER_ID),
        new PreviewOptions(),
        async (tx) => {
          expect(tx.preview).toBe(true);
          await tx.query(
            "INSERT INTO public.notes (tenant_id, body) VALUES ($1::uuid, 'must-rollback')",
            [TENANT_ID],
          );
          return "previewed";
        },
      );
      expect(previewRes.status).toBe("previewed");
      const afterPreview = await admin.query<{ readonly cnt: string }>(
        "SELECT count(*)::text AS cnt FROM public.notes",
      );
      expect(Number(afterPreview.rows[0]?.cnt)).toBe(0);

      const noteOut = outputShape({ body: codecs.text });
      class IdempotentOptions {
        readonly operation = "r25.runner_proto_idemp";
        readonly output = noteOut;
        readonly prefix = "idem-proto";
        idempotency() {
          return { key: `${this.prefix}-k1`, canonicalInput: { v: 1 } };
        }
      }
      let runs = 0;
      const firstIdem = await runner.withScope(
        asTenant(TENANT_ID, USER_ID),
        new IdempotentOptions(),
        async (tx) => {
          runs += 1;
          await tx.query(
            "INSERT INTO public.notes (tenant_id, body) VALUES ($1::uuid, 'persisted-once')",
            [TENANT_ID],
          );
          return { body: "persisted-once" };
        },
      );
      expect(firstIdem.status).toBe("applied");
      const replayIdem = await runner.withScope(
        asTenant(TENANT_ID, USER_ID),
        new IdempotentOptions(),
        async () => {
          runs += 1;
          return { body: "should-not-run" };
        },
      );
      expect(replayIdem.status).toBe("applied");
      if (replayIdem.status === "applied") {
        expect(replayIdem.replayed).toBe(true);
        expect(replayIdem.value).toEqual({ body: "persisted-once" });
      }
      expect(runs).toBe(1);

      // 3. Astra H3 live proof: queueFromOverlay & verifyOverlay enforce uuid lease_epoch on prunable standard queues
      const prunableOverlay = defineOverlay({
        tables: {
          "public.std_uuid_q": {
            scope: { kind: "tenant" },
            primaryKey: ["tenant_id", "id"],
            lifecycle: {
              kind: "queue",
              mode: "standard",
              leaseEpochColumn: "lease_epoch",
              retentionDays: 7,
              pruneFunction: "app.prune_std_uuid_q",
              mutableDeliveryColumns: [
                "status",
                "attempts",
                "lease_epoch",
                "available_at",
                "delivered_at",
                "updated_at",
              ],
            },
          },
          "public.std_attempts_only_q": {
            scope: { kind: "tenant" },
            primaryKey: ["tenant_id", "id"],
            lifecycle: {
              kind: "queue",
              mode: "standard",
              retentionDays: 7,
              pruneFunction: "app.prune_std_att_q",
              mutableDeliveryColumns: [
                "status",
                "attempts",
                "available_at",
                "delivered_at",
                "updated_at",
              ],
            },
          },
          "public.std_cascade_q": {
            scope: { kind: "tenant" },
            primaryKey: ["tenant_id", "id"],
            lifecycle: {
              kind: "queue",
              mode: "standard",
              mutableDeliveryColumns: ["status", "attempts", "available_at"],
            },
          },
        },
      });

      // queueFromOverlay rejects prunable standard queue lacking uuid lease_epoch!
      expect(() =>
        queueFromOverlay(prunableOverlay, "public.std_attempts_only_q", {
          primaryKey: ["tenant_id", "id"],
          columns: {
            tenant_id: codecs.uuid,
            id: codecs.uuid,
            payload: codecs.text,
            status: codecs.text,
            attempts: codecs.integer,
            available_at: codecs.timestamptz,
            delivered_at: nullableField(codecs.timestamptz),
            updated_at: codecs.timestamptz,
          },
        }),
      ).toThrowError(expect.objectContaining({ code: "PGCANON_UNSAFE_PRUNABLE_QUEUE_LEASE" }));

      // queueFromOverlay accepts prunable standard queue WITH uuid lease_epoch!
      const stdUuidQueue = queueFromOverlay(prunableOverlay, "public.std_uuid_q", {
        primaryKey: ["tenant_id", "id"],
        columns: {
          tenant_id: codecs.uuid,
          id: codecs.uuid,
          payload: codecs.text,
          status: codecs.text,
          attempts: codecs.integer,
          lease_epoch: nullableField(codecs.uuid),
          available_at: codecs.timestamptz,
          delivered_at: nullableField(codecs.timestamptz),
          updated_at: codecs.timestamptz,
        },
      });

      // verifyOverlay flags BOTH std_attempts_only_q (retention + DELETE) and std_cascade_q (ON DELETE CASCADE),
      // while accepting std_uuid_q (uuid lease_epoch)!
      const snap = await introspectCatalogRaw(admin);
      const ov = verifyOverlay(snap, prunableOverlay);
      expect(
        ov.errors.some(
          (e) => e.code === "UNSAFE_QUEUE_PRUNING" && e.object === "table:public.std_uuid_q",
        ),
      ).toBe(false);
      expect(
        ov.errors.some(
          (e) =>
            e.code === "UNSAFE_QUEUE_PRUNING" && e.object === "table:public.std_attempts_only_q",
        ),
      ).toBe(true);
      expect(
        ov.errors.some(
          (e) => e.code === "UNSAFE_QUEUE_PRUNING" && e.object === "table:public.std_cascade_q",
        ),
      ).toBe(true);

      // Live PG 18.7 deterministic standard-queue prune+recreate ABA proof:
      const sysScope = asSystem("r25-std-worker").forTenant(TENANT_ID, "r25_std_aba");
      await admin.query(
        `INSERT INTO public.std_uuid_q (tenant_id, id, payload, status, attempts, available_at)
         VALUES ($1::uuid, $2::uuid, 'job-v1', 'pending', 0, pg_catalog.now() - interval '5 seconds')`,
        [TENANT_ID, JOB_ID],
      );
      const claimA = await claimQueueBatch(worker, stdUuidQueue, {
        scope: sysScope,
        limit: 1,
        leaseSeconds: 60,
      });
      expect(claimA.items).toHaveLength(1);
      const leaseA = claimA.items[0]?.lease_epoch;
      expect(typeof leaseA).toBe("string");
      expect(claimA.items[0]?.attempts).toBe(1);

      // Simulate lease expiry -> Worker B reclaims & delivers -> row is PRUNED -> SAME key reinserted & claimed!
      await admin.query(
        "UPDATE public.std_uuid_q SET available_at = pg_catalog.now() - interval '5 seconds' WHERE id = $1::uuid",
        [JOB_ID],
      );
      const claimB = await claimQueueBatch(worker, stdUuidQueue, {
        scope: sysScope,
        limit: 1,
        leaseSeconds: 60,
      });
      const leaseB = claimB.items[0]?.lease_epoch;
      expect(typeof leaseB).toBe("string");
      expect(leaseB).not.toBe(leaseA);
      const doneB = await completeQueueItem(worker, stdUuidQueue, {
        scope: sysScope,
        key: { tenant_id: TENANT_ID, id: JOB_ID },
        outcome: "delivered",
        expectedLeaseEpoch: leaseB as string,
      });
      expect(doneB.updated).toBe(true);

      // Prune completed row and reinsert brand-new work with the EXACT same PK!
      await admin.query(
        "DELETE FROM public.std_uuid_q WHERE tenant_id = $1::uuid AND id = $2::uuid",
        [TENANT_ID, JOB_ID],
      );
      await admin.query(
        `INSERT INTO public.std_uuid_q (tenant_id, id, payload, status, attempts, available_at)
         VALUES ($1::uuid, $2::uuid, 'job-v2', 'pending', 0, pg_catalog.now() - interval '5 seconds')`,
        [TENANT_ID, JOB_ID],
      );
      const claimC = await claimQueueBatch(worker, stdUuidQueue, {
        scope: sysScope,
        limit: 1,
        leaseSeconds: 60,
      });
      const leaseC = claimC.items[0]?.lease_epoch;
      expect(claimC.items[0]?.attempts).toBe(1);
      expect(leaseC).not.toBe(leaseA);

      // Worker A's delayed completion carries BOTH attempts = 1 AND stale leaseA -> MUST NOT touch job-v2!
      const staleA = await completeQueueItem(worker, stdUuidQueue, {
        scope: sysScope,
        key: { tenant_id: TENANT_ID, id: JOB_ID },
        outcome: "delivered",
        expectedLeaseEpoch: leaseA as string,
        expectedAttempts: 1,
      });
      expect(staleA.updated).toBe(false);

      // Worker C still owns job-v2 and completes it cleanly!
      const doneC = await completeQueueItem(worker, stdUuidQueue, {
        scope: sysScope,
        key: { tenant_id: TENANT_ID, id: JOB_ID },
        outcome: "delivered",
        expectedLeaseEpoch: leaseC as string,
        expectedAttempts: 1,
      });
      expect(doneC.updated).toBe(true);
    } finally {
      await Promise.allSettled([worker.close(), web.close(), admin.close()]);
      await clone.drop();
    }
  }, 60_000);

  it("Astra H4 (live PG 18.7): prepareTemplateDatabase & cloneTemplateDatabase snapshot caller options synchronously before first await", async () => {
    const existingName = `pgc_r25_keep_${process.pid}`;
    const keepTpl = await prepareTemplateDatabase({
      adminUrl,
      templateName: existingName,
      migrations: [{ name: "0001_marker.sql", sql: "CREATE TABLE public.keep_marker (id int);" }],
    });
    try {
      const mutableOpts: {
        adminUrl: string;
        templateName: string;
        replaceExisting: boolean;
        migrations: { name: string; sql: string }[];
      } = {
        adminUrl,
        templateName: existingName,
        replaceExisting: false,
        migrations: [{ name: "0001_wipe.sql", sql: "CREATE TABLE public.wiped (id int);" }],
      };
      const prepPromise = prepareTemplateDatabase(mutableOpts as PrepareTemplateOptions);
      // Immediately mutate caller-owned options BEFORE first await settles!
      mutableOpts.replaceExisting = true;
      mutableOpts.adminUrl = "postgres://invalid-host:1/invalid";
      mutableOpts.migrations.push({ name: "0002_bad.sql", sql: "SELECT 1/0;" });

      await expect(prepPromise).rejects.toSatisfy(
        (e: unknown) => isPgCanonInvariantError(e) && e.code === "PGCANON_TEMPLATE_EXISTS",
      );

      // Confirm the original database and its OID/table are completely untouched!
      const checkDriver = createPgDriver({
        connectionString: adminUrl.replace(/\/[^/?]+(\?|$)/, `/${existingName}$1`),
        max: 1,
      });
      try {
        const tbl = await checkDriver.query<{ readonly reg: string | null }>(
          "SELECT to_regclass('public.keep_marker')::text AS reg",
        );
        expect(tbl.rows[0]?.reg).toBe("keep_marker");
      } finally {
        await checkDriver.close();
      }

      // Clone option snapshotting: mutate template descriptor right after starting cloneTemplateDatabase!
      const mutableTpl = {
        adminUrl: keepTpl.adminUrl,
        templateName: keepTpl.templateName,
        templateOid: keepTpl.templateOid,
      };
      const clonePromise = cloneTemplateDatabase(mutableTpl, `pgc_r25_clone_${process.pid}`);
      mutableTpl.adminUrl = "postgres://invalid-host:1/invalid";
      mutableTpl.templateOid = "999999999";
      const cloned = await clonePromise;
      try {
        expect(cloned.dbName).toBe(`pgc_r25_clone_${process.pid}`);
      } finally {
        await cloned.drop();
      }
    } finally {
      await keepTpl.drop().catch(() => {});
    }
  }, 60_000);

  it("Astra M3 & Opus L1 (live PG 18.7): missing extra identity sequence state fails closed AND STORAGE PLAIN 4-byte COPY header regression is caught in compatible mode", async () => {
    const refClone = await cloneTemplateDatabase(template, `pgc_r25_ref_${process.pid}`);
    const liveClone = await cloneTemplateDatabase(template, `pgc_r25_live2_${process.pid}`);
    const refAdmin = createPgDriver({ connectionString: refClone.urlFor("postgres"), max: 2 });
    const liveAdmin = createPgDriver({ connectionString: liveClone.urlFor("postgres"), max: 2 });
    try {
      // Opus L1 live PG 18.7 repro: 65 x varchar(30) STORAGE PLAIN NOT NULL + id bigint PK
      const plainCols = Array.from({ length: 65 }, (_, i) => `c${i} varchar(30) NOT NULL`).join(
        ", ",
      );
      const setPlain = Array.from(
        { length: 65 },
        (_, i) => `ALTER COLUMN c${i} SET STORAGE PLAIN`,
      ).join(", ");
      const baseDdl = `
        CREATE TABLE public.plain_copy (
          id bigint PRIMARY KEY,
          ${plainCols}
        );
        ALTER TABLE public.plain_copy ${setPlain};
        CREATE TABLE public.ident_tbl (id bigint PRIMARY KEY);
      `;
      await refAdmin.execScript?.(baseDdl);
      await liveAdmin.execScript?.(baseDdl);

      // Add 10 bigint NOT NULL DEFAULT 1 columns to live `plain_copy` AND a safe identity col to `ident_tbl`
      const addBigints = Array.from(
        { length: 10 },
        (_, i) => `ADD COLUMN e${i} bigint NOT NULL DEFAULT 1`,
      ).join(", ");
      await liveAdmin.execScript?.(`
        ALTER TABLE public.plain_copy ${addBigints};
        ALTER TABLE public.ident_tbl
          ADD COLUMN seq_id bigint GENERATED BY DEFAULT AS IDENTITY (START WITH 1 MAXVALUE 10000000);
      `);

      // Live PG 18.7 COPY proof via psql: identical full-width 30x4B UTF-8 CSV loads into ref
      // cleanly, while loading into live fails with 54000 (`row is too big`)!
      const psql = findPsqlPath();
      const utf8Thirty = "😀".repeat(30); // 30 chars = 120 UTF-8 bytes (<= 126B, 4B header under COPY!)
      const copyLine = `1\t${Array.from({ length: 65 }, () => utf8Thirty).join("\t")}\n`;
      const copyCols = `id, ${Array.from({ length: 65 }, (_, i) => `c${i}`).join(", ")}`;
      const copySql = `COPY public.plain_copy (${copyCols}) FROM STDIN;\n${copyLine}\\.\n`;
      const { mkdtemp, rm, writeFile } = await import("node:fs/promises");
      const { tmpdir } = await import("node:os");
      const dir = await mkdtemp(join(tmpdir(), "pgcanon-r25-copy-"));
      try {
        const sqlFile = join(dir, "load.sql");
        await writeFile(sqlFile, copySql, "utf8");
        await execFile(psql, ["-v", "ON_ERROR_STOP=1", "-f", sqlFile, refClone.urlFor("postgres")]);
        await expect(
          execFile(psql, ["-v", "ON_ERROR_STOP=1", "-f", sqlFile, liveClone.urlFor("postgres")]),
        ).rejects.toThrow(/row is too big/i);
      } finally {
        await rm(dir, { recursive: true, force: true });
      }

      const refSnap = await introspectCatalogRaw(refAdmin);
      const liveSnap = await introspectCatalogRaw(liveAdmin);
      const compat = diffCatalogSnapshots(liveSnap, refSnap, { mode: "compatible" });

      // Opus L1 caught in compatible mode!
      expect(
        compat.errors.some(
          (e) =>
            e.code === "INCOMPATIBLE_TABLE_TUPLE_WIDTH" && e.object === "table:public.plain_copy",
        ),
      ).toBe(true);

      // Astra M3: live snapshot WITH complete sequence state passes for `ident_tbl.seq_id`!
      expect(
        compat.errors.some(
          (e) =>
            e.code === "INCOMPATIBLE_EXTRA_COLUMN" && e.object === "column:public.ident_tbl.seq_id",
        ),
      ).toBe(false);

      // Astra M3: synthetic/partial snapshot OMITTING `lastValue` / `isCalled` FAILS CLOSED!
      const stripSeqState = (snap: CatalogSnapshot): CatalogSnapshot => ({
        ...snap,
        columns: snap.columns.map((c) => {
          if (c.table !== "ident_tbl" || c.name !== "seq_id" || !c.identitySequence) return c;
          const { lastValue: _lv, isCalled: _ic, ...restSeq } = c.identitySequence;
          return { ...c, identitySequence: restSeq };
        }),
      });
      const partialCompat = diffCatalogSnapshots(stripSeqState(liveSnap), refSnap, {
        mode: "compatible",
      });
      expect(
        partialCompat.errors.some(
          (e) =>
            e.code === "INCOMPATIBLE_EXTRA_COLUMN" && e.object === "column:public.ident_tbl.seq_id",
        ),
      ).toBe(true);
    } finally {
      await Promise.allSettled([refAdmin.close(), liveAdmin.close()]);
      await refClone.drop();
      await liveClone.drop();
    }
  }, 60_000);
});
