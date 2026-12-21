/**
 * Core invariant: Round 2 audit regression suite (Claude Opus XHigh + GPT-6.3-Astra XHigh)
 * verifying every confirmed High and architectural Medium/Low fix on both unit mocks and
 * live PostgreSQL 18.7:
 * - Opus H1: un-releasable web advisory-lock pin (`app.web_scope_pinned()`) blocks
 *   `PGC01` re-entry even after clearing `app.web_scope_proof` via `set_config(..., '', true)`.
 * - Opus H2: `verifyOverlay` rejects `TRUNCATE`, `TRIGGER`, `REFERENCES` (table & column)
 *   for runtime roles; `emitOverlayPolicyStubs` revokes `PUBLIC, app_web, app_worker` upfront.
 * - Astra H-01: confirmed receipt replay & conflict survive cleanup `ROLLBACK` connection loss
 *   (destroying the connection without downgrading to `ConnectionLost`).
 * - Astra H-02: unacknowledged `BEGIN` (e.g. client-side `Query read timeout`) poisons and
 *   destroys the leased connection in BOTH `withScope` and `claimQueueBatch`.
 * - Astra H-03 / Opus M7: coalescing queue with `maxAttempts: 1` invalidated during processing
 *   resets `attempts = 0` on revision-mismatch requeue while keeping `lease_epoch` monotonic.
 * - Astra H-04 / Opus M1: merged same-table `acquireLocks` uses PostgreSQL-owned typed `GROUP BY`
 *   membership so uppercase UUIDs and unscaled numerics (`"1"` vs `"1.00"`) never drop rows.
 * - Astra H-05 / H-06 / M-02 / M-03 / M-04 / Opus M4 / M5: live PG 18.7 persistence drift
 *   (`UNLOGGED` vs `LOGGED`), partition-local CHECK & UNIQUE INDEX drift, PG 18 compatible-mode
 *   `ADD COLUMN ... NOT NULL DEFAULT ...`, exact column-order drift, deferred set-invariant
 *   timing check, view write-privilege drift, and table rewrite-rule detection.
 * - Opus M2 / L5 / L6 / L8 / L10 + Astra M-05 / M-07 / M-09 / M-10 / M-13 / M-14 / L-01 / L-03:
 *   UUID canonicalization at scope creation, sparse array rejection, Gregorian calendar
 *   validation (early years `0099` + impossible Feb 30), cyclic canonical JSON, `DETACH PARTITION
 *   CONCURRENTLY`, UTF-8 byte truncation of `application_name`, `completeQueueItem` `retryDelaySeconds`,
 *   OID-bound idempotent clone `drop()`, PgBouncer INI control-char rejection, early-settlement
 *   racing in `waitUntilBlockedBy`, and `--allow-dirty --commit` rejection in `scripts/release.mjs`.
 */

import { execFile as execFileCb } from "node:child_process";
import { resolve } from "node:path";
import { promisify } from "node:util";
import {
  asActor,
  asSystem,
  assertCanonicalPgInstant,
  asTenant,
  asUser,
  canonicalJsonStringify,
  codecs,
  createPgDriver,
  isPgCanonInvariantError,
  outputShape,
  type PgConnection,
  type PgDriver,
  shape,
} from "@pgcanon/core";
import { requiresNonTransactionalExecution } from "@pgcanon/core/internal";
import {
  buildConnectionUrl,
  cloneTemplateDatabase,
  prepareTemplateDatabase,
  startPgBouncer,
  type TemplateDatabaseHandle,
  waitUntilBlockedBy,
} from "@pgcanon/pgtest";
import {
  acquireLocks,
  claimQueueBatch,
  completeCoalescingItem,
  completeQueueItem,
  defineQueue,
  withScope,
} from "@pgcanon/tx";
import { buildApplicationNameStatement } from "@pgcanon/tx/internal";
import {
  defineOverlay,
  diffCatalogSnapshots,
  emitKernelBootstrapSql,
  emitOverlayPolicyStubs,
  emitTenantEntrySql,
  introspectCatalogRaw,
  verifyKernelRuntimeContract,
  verifyOverlay,
} from "@pgcanon/verify";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";

const execFile = promisify(execFileCb);
const REPO_ROOT = resolve(import.meta.dirname, "../../..");

const TENANT_A = "019a0000-0000-7000-8000-000000000001";
const TENANT_B = "019a0000-0000-7000-8000-000000000002";
const USER_A = "019a0000-0000-7000-8000-000000000011";
const USER_B = "019a0000-0000-7000-8000-000000000012";
const ROW_1 = "019a0000-0000-7000-8000-000000000101";
const ROW_2 = "019a0000-0000-7000-8000-000000000102";

async function expectInvariant(fn: () => unknown, code: string): Promise<void> {
  try {
    await fn();
    expect.unreachable(`Expected PgCanonInvariantError(${code})`);
  } catch (err) {
    expect(isPgCanonInvariantError(err) && err.code === code, `Got: ${String(err)}`).toBe(true);
  }
}

describe("Round 2 pre-0.1.0 audit regressions (Opus XHigh + Astra XHigh)", () => {
  let tpl: TemplateDatabaseHandle | undefined;
  let adminUrl = "";

  const r2Overlay = defineOverlay({
    tables: {
      tenants: { scope: { kind: "tenant", tenantKey: "id" } },
      users: { scope: { kind: "principal", userKey: "id" } },
      tenant_members: { scope: { kind: "tenant" } },
      items: { scope: { kind: "tenant" } },
      tile_dirty: {
        scope: { kind: "world", readPolicy: "custom" },
        lifecycle: {
          kind: "queue",
          mode: "coalescing",
          revColumn: "dirty_rev",
          leaseEpochColumn: "lease_epoch",
          mutableDeliveryColumns: ["status", "available_at", "attempts", "lease_epoch"],
        },
      },
      ledger_lines: { scope: { kind: "tenant" } },
      system_access_log: {
        scope: { kind: "tenant" },
        lifecycle: {
          kind: "appendOnlyWithRetention",
          minAgeDays: 365,
          actor: "retention_owner",
          ageColumn: "entered_at",
          pruneFunction: "app.prune_system_access_log",
        },
      },
      command_receipts: {
        scope: { kind: "tenant" },
        lifecycle: {
          kind: "appendOnlyWithRetention",
          minAgeDays: 30,
          actor: "retention_owner",
          ageColumn: "created_at",
          pruneFunction: "app.prune_command_receipts",
        },
      },
    },
    invariants: [
      {
        kind: "setInvariant",
        name: "ledger_balanced",
        table: "ledger_lines",
        triggerName: "ledger_lines_balanced_trg",
        constraintNames: [],
        deferred: true,
      },
    ],
    receipts: {},
  });

  beforeAll(async () => {
    const cfg = inject("pgTestConfig");
    adminUrl = cfg.adminUrl;
    const bootstrapSql = emitKernelBootstrapSql({
      passwords: {
        migrator: "pgcanon_migrator",
        appWeb: "pgcanon_app_web",
        appWorker: "pgcanon_app_worker",
      },
    });
    const schemaSql = `
      SET ROLE migrator;
      CREATE TABLE public.tenants (id uuid PRIMARY KEY);
      CREATE TABLE public.users (id uuid PRIMARY KEY);
      CREATE TABLE public.tenant_members (
        tenant_id uuid NOT NULL REFERENCES public.tenants(id),
        user_id uuid NOT NULL REFERENCES public.users(id),
        role text NOT NULL,
        PRIMARY KEY (tenant_id, user_id)
      );
      CREATE TABLE public.items (
        tenant_id uuid NOT NULL REFERENCES public.tenants(id),
        id uuid NOT NULL,
        amount numeric(10, 2) NOT NULL,
        label text NOT NULL,
        PRIMARY KEY (tenant_id, id)
      );
      CREATE TABLE public.tile_dirty (
        rx integer NOT NULL,
        ry integer NOT NULL,
        dirty_rev bigint NOT NULL DEFAULT 1,
        status text NOT NULL DEFAULT 'pending',
        available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
        attempts integer NOT NULL DEFAULT 0,
        lease_epoch bigint NOT NULL DEFAULT 0,
        PRIMARY KEY (rx, ry)
      );
      CREATE TABLE public.ledger_lines (
        tenant_id uuid NOT NULL REFERENCES public.tenants(id),
        id uuid NOT NULL,
        delta integer NOT NULL,
        PRIMARY KEY (tenant_id, id)
      );
      CREATE OR REPLACE FUNCTION app.check_ledger_balanced()
      RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, app, pg_temp
      AS $$ BEGIN RETURN NULL; END; $$;
      CREATE CONSTRAINT TRIGGER ledger_lines_balanced_trg
        AFTER INSERT OR UPDATE OR DELETE ON public.ledger_lines
        DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW EXECUTE FUNCTION app.check_ledger_balanced();
      RESET ROLE;
    `;
    const tenantEntrySql = emitTenantEntrySql({
      tenantsTable: "public.tenants",
      usersTable: "public.users",
      membersTable: "public.tenant_members",
    });
    const stubsSql = emitOverlayPolicyStubs(r2Overlay);
    tpl = await prepareTemplateDatabase({
      adminUrl,
      templateName: `pgc_r2_audit_${process.pid}`,
      replaceExisting: true,
      migrations: [
        { name: "0001_bootstrap.sql", sql: bootstrapSql },
        { name: "0002_schema.sql", sql: schemaSql },
        { name: "0003_entries.sql", sql: tenantEntrySql },
        { name: "0004_stubs.sql", sql: stubsSql },
      ],
    });
  }, 60_000);

  afterAll(async () => {
    await tpl?.drop();
  });

  it("Unit fixes: Opus M2/L5/L6/L8/L10 + Astra H-01/H-02/M-05/M-07/M-09/M-10/M-14/L-03", async () => {
    // Opus M2: UUID identities are canonicalized to lowercase once at scope creation
    const upperTenant = TENANT_A.toUpperCase();
    const upperUser = USER_A.toUpperCase();
    expect(asTenant(upperTenant, upperUser).tenantId).toBe(TENANT_A);
    expect(asTenant(upperTenant, upperUser).userId).toBe(USER_A);
    expect(asUser(upperUser).userId).toBe(USER_A);
    expect(asActor(upperUser).actorId).toBe(USER_A);
    expect(asSystem("worker").forTenant(upperTenant, "check").tenantId).toBe(TENANT_A);

    // Astra M-09: sparse arrays rejected by outputShape array codecs
    const arrShape = outputShape({ items: shape.array(codecs.integer) });
    const sparse = new Array<number>(2);
    sparse[0] = 1;
    await expectInvariant(() => arrShape.toWire({ items: sparse }), "PGCANON_OUTPUT_SPARSE_ARRAY");

    // Astra M-10: Gregorian calendar validation rejects Feb 30 and preserves early year 0099
    await expectInvariant(
      () => assertCanonicalPgInstant("2026-02-30T12:00:00.000000Z"),
      "PGCANON_INVALID_INSTANT",
    );
    await expectInvariant(
      () => assertCanonicalPgInstant("2026-01-01T25:00:00.000000Z"),
      "PGCANON_INVALID_INSTANT",
    );
    expect(codecs.date.encode("0099-05-01")).toBe("0099-05-01");
    expect(codecs.date.encode("2024-02-29")).toBe("2024-02-29");
    await expectInvariant(() => codecs.date.encode("2025-02-29"), "PGCANON_INVALID_DATE");

    // Opus L10: cyclic canonicalJsonStringify throws invariant error (not RangeError)
    const cyclic: Record<string, unknown> = {};
    cyclic["self"] = cyclic;
    await expectInvariant(() => canonicalJsonStringify(cyclic), "PGCANON_CYCLIC_CANONICAL_JSON");

    // Opus L10: UTF-8 byte truncation of application_name (63 bytes max, never splits emoji)
    const emojiName = `${"a".repeat(61)}🚀tail`;
    const appStmt = buildApplicationNameStatement("op.utf8", emojiName);
    expect(appStmt).not.toBeNull();
    expect(new TextEncoder().encode(String(appStmt?.params[0])).length).toBeLessThanOrEqual(63);
    expect(String(appStmt?.params[0])).toBe("a".repeat(61));

    // Opus L6: ALTER TABLE ... DETACH PARTITION ... CONCURRENTLY triggers non-transactional split
    expect(
      requiresNonTransactionalExecution(
        "SELECT 1; ALTER TABLE public.events DETACH PARTITION public.events_2025 CONCURRENTLY;",
      ),
    ).toBe(true);

    // Opus L8 + H2: world.readPolicy: "custom" emits USING (false) + stubs revoke runtime roles upfront
    const stubSql = emitOverlayPolicyStubs(r2Overlay);
    expect(stubSql).toContain(
      'REVOKE ALL ON TABLE "public"."items" FROM PUBLIC, app_web, app_worker;',
    );
    expect(stubSql).toContain('TODO: world table public.tile_dirty declares readPolicy: "custom"');
    expect(stubSql).toContain('CREATE POLICY "tile_dirty_web_select"');

    // Astra M-05: defineOverlay rejects coalescing queue without revColumn at runtime
    await expectInvariant(
      () =>
        defineOverlay({
          tables: {
            bad_q: {
              scope: { kind: "world", readPolicy: "public" },
              lifecycle: { kind: "queue", mode: "coalescing" } as never,
            },
          },
        }),
      "PGCANON_OVERLAY_INVALID_LIFECYCLE",
    );

    // Astra M-07: completeQueueItem applies retryDelaySeconds even when available_at omitted from columns
    const seenCompleteSql: string[] = [];
    const captureQueueDriver: PgDriver = {
      async connect() {
        return {
          async query(sql: string) {
            seenCompleteSql.push(sql);
            if (sql.includes("enter_worker")) {
              return {
                rows: [{ now_utc: "2026-12-20T00:00:00.000000Z" }],
                rowCount: 1,
                command: "SELECT",
              } as never;
            }
            if (sql === "COMMIT") return { rows: [], rowCount: 0, command: "COMMIT" } as never;
            return { rows: [], rowCount: 1, command: "UPDATE" } as never;
          },
          release() {},
        };
      },
      async query() {
        return { rows: [], rowCount: 0, command: "SELECT" };
      },
      async close() {},
    };
    const minimalQueue = defineQueue({
      table: "outbox",
      primaryKey: ["id"],
      columns: { id: codecs.uuid, attempts: codecs.integer },
    });
    await completeQueueItem(captureQueueDriver, minimalQueue, {
      scope: asSystem("w"),
      key: { id: ROW_1 },
      outcome: "retry",
      expectedAttempts: 1,
      retryDelaySeconds: 15,
    });
    expect(
      seenCompleteSql.some((s) => s.includes('"available_at" = pg_catalog.clock_timestamp()')),
    ).toBe(true);

    // Astra H-01: confirmed receipt replay MUST return status="applied", replayed=true even if
    // cleanup ROLLBACK loses the connection (destroying the connection instead of returning ConnectionLost)!
    const releaseFlagsH01: boolean[] = [];
    let attemptH01 = 0;
    const replayShape = outputShape({ ok: codecs.boolean });
    const h01Driver: PgDriver = {
      async connect() {
        attemptH01 += 1;
        const curAttempt = attemptH01;
        return {
          async query(sql: string) {
            if (sql.includes("enter_tenant_user")) {
              return {
                rows: [{ now_utc: "2026-12-20T00:00:00.000000Z", actor_role: "owner" }],
                rowCount: 1,
                command: "SELECT",
              } as never;
            }
            if (sql.includes("FROM public.command_receipts")) {
              if (curAttempt === 1) return { rows: [], rowCount: 0, command: "SELECT" } as never;
              // Attempt 2: return committed receipt matching canonical fingerprint
              const { computeCommandFingerprint } = await import("@pgcanon/tx/internal");
              const fp = computeCommandFingerprint({ x: 1 });
              return {
                rows: [
                  {
                    id: ROW_1,
                    command_fingerprint: fp,
                    fingerprint_version: "1",
                    outcome_schema_version: "1",
                    outcome_json: JSON.stringify({ ok: true }),
                  },
                ],
                rowCount: 1,
                command: "SELECT",
              } as never;
            }
            if (sql.includes("INSERT INTO public.command_receipts")) {
              return { rows: [{ id: ROW_1 }], rowCount: 1, command: "INSERT" } as never;
            }
            if (sql === "COMMIT") {
              throw Object.assign(new Error("connection terminated unexpectedly"), {
                code: "ECONNRESET",
              });
            }
            if (sql === "ROLLBACK" && curAttempt === 2) {
              throw Object.assign(new Error("connection terminated unexpectedly"), {
                code: "ECONNRESET",
              });
            }
            return { rows: [], rowCount: 1, command: "OK" } as never;
          },
          release(destroy?: boolean) {
            releaseFlagsH01.push(destroy === true);
          },
        };
      },
      async query() {
        return { rows: [], rowCount: 0, command: "SELECT" };
      },
      async close() {},
    };
    const h01Res = await withScope(
      h01Driver,
      asTenant(TENANT_A, USER_A),
      {
        operation: "r2.h01",
        maxRetries: 1,
        idempotency: () => ({ key: "idem-h01", canonicalInput: { x: 1 } }),
        output: replayShape,
      },
      async () => ({ ok: true }),
    );
    expect(h01Res.status).toBe("applied");
    if (h01Res.status === "applied") {
      expect(h01Res.replayed).toBe(true);
      expect(h01Res.value).toEqual({ ok: true });
    }
    expect(releaseFlagsH01).toEqual([true, true]);

    // Astra H-02: unacknowledged BEGIN (client-side Query read timeout) MUST destroy connection
    // in BOTH withScope and claimQueueBatch!
    const releaseFlagsH02: boolean[] = [];
    const beginTimeoutDriver: PgDriver = {
      async connect() {
        return {
          async query(sql: string) {
            if (sql.includes("BEGIN ISOLATION LEVEL")) {
              throw new Error("Query read timeout");
            }
            return { rows: [], rowCount: 0, command: "SELECT" };
          },
          release(destroy?: boolean) {
            releaseFlagsH02.push(destroy === true);
          },
        };
      },
      async query() {
        return { rows: [], rowCount: 0, command: "SELECT" };
      },
      async close() {},
    };
    await expect(
      withScope(
        beginTimeoutDriver,
        asTenant(TENANT_A, USER_A),
        { operation: "r2.h02", maxRetries: 0 },
        async () => "never",
      ),
    ).rejects.toThrow("Query read timeout");
    await expect(
      claimQueueBatch(beginTimeoutDriver, minimalQueue, {
        scope: asSystem("w"),
        limit: 1,
        leaseSeconds: 30,
      }),
    ).rejects.toThrow("Query read timeout");
    expect(releaseFlagsH02).toEqual([true, true]);

    // Astra L-03: waitUntilBlockedBy throws PGCANON_DID_NOT_BLOCK immediately when racingPromise
    // settles early even while observer.query hangs!
    const hangingObserver: PgConnection = {
      query: () => new Promise(() => {}),
    };
    const t0 = Date.now();
    await expectInvariant(
      () =>
        waitUntilBlockedBy({
          observer: hangingObserver,
          blockedPid: 42,
          expectedBlockerPid: 41,
          racingPromise: Promise.resolve("fast-exit"),
          timeoutMs: 5_000,
        }),
      "PGCANON_DID_NOT_BLOCK",
    );
    expect(Date.now() - t0).toBeLessThan(1_000);

    // Opus L5: PgBouncer rejects newline/control chars in database/host/users upfront
    await expectInvariant(
      () =>
        startPgBouncer({
          database: "db\nauth_type=trust",
          targetHost: "127.0.0.1",
          targetPort: 5432,
          users: [],
        }),
      "PGCANON_INVALID_PGBOUNCER_OPTION",
    );
    await expectInvariant(
      () =>
        startPgBouncer({
          database: "db",
          targetHost: "127.0.0.1\nlisten_addr=0.0.0.0",
          targetPort: 5432,
          users: [],
        }),
      "PGCANON_INVALID_PGBOUNCER_OPTION",
    );

    // Astra M-14: --allow-dirty --commit rejected with exit 2
    await expect(
      execFile(process.execPath, [
        resolve(REPO_ROOT, "scripts/release.mjs"),
        "0.1.0",
        "--allow-dirty",
        "--commit",
      ]),
    ).rejects.toMatchObject({ code: 2 });
  });

  it("Live PG 18.7: Opus H1/H2/M1/M2/M4/M5 + Astra H-03/H-04/H-05/H-06/M-02/M-03/M-04/M-13", async () => {
    expect(tpl).toBeDefined();
    const clone = await cloneTemplateDatabase(
      tpl as TemplateDatabaseHandle,
      `pgc_r2_live_${process.pid}`,
    );
    const admin = createPgDriver({
      connectionString: buildConnectionUrl(adminUrl, { database: clone.dbName }),
      max: 2,
    });
    const web = createPgDriver({
      connectionString: clone.urlFor("app_web", "pgcanon_app_web"),
      max: 2,
    });
    const worker = createPgDriver({
      connectionString: clone.urlFor("app_worker", "pgcanon_app_worker"),
      max: 2,
    });

    try {
      // Runtime contract includes app.web_scope_pinned()
      const rt = await verifyKernelRuntimeContract(admin);
      expect(rt.ok, JSON.stringify(rt.diagnostics)).toBe(true);

      // Seed tenants, users, members, items, and coalescing tile row
      await admin.query(`INSERT INTO public.tenants (id) VALUES ($1::uuid), ($2::uuid)`, [
        TENANT_A,
        TENANT_B,
      ]);
      await admin.query(`INSERT INTO public.users (id) VALUES ($1::uuid), ($2::uuid)`, [
        USER_A,
        USER_B,
      ]);
      await admin.query(
        `INSERT INTO public.tenant_members (tenant_id, user_id, role)
         VALUES ($1::uuid, $2::uuid, 'owner'), ($3::uuid, $4::uuid, 'owner')`,
        [TENANT_A, USER_A, TENANT_B, USER_B],
      );
      await admin.query(
        `INSERT INTO public.items (tenant_id, id, amount, label)
         VALUES ($1::uuid, $2::uuid, 1.00, 'first'), ($1::uuid, $3::uuid, 2.50, 'second')`,
        [TENANT_A, ROW_1, ROW_2],
      );
      await admin.query(`INSERT INTO public.tile_dirty (rx, ry, dirty_rev) VALUES (10, 20, 1)`);

      // 1. Opus H1 LIVE NEGATIVE CONTROL: clearing app.web_scope_proof inside withScope MUST NOT
      //    bypass the single-entry PGC01 pin!
      await expectInvariant(
        () =>
          withScope(
            web,
            asTenant(TENANT_A, USER_A),
            { operation: "r2.h1_clear_proof_reentry" },
            async (tx) => {
              await tx.pgClient.query(
                "SELECT pg_catalog.set_config('app.web_scope_proof', '', true)",
              );
              await tx.pgClient.query(
                "SELECT * FROM app.enter_tenant_user($1::uuid, $2::uuid, NULL::text[])",
                [TENANT_B, USER_B],
              );
            },
          ),
        "PGC01",
      );

      // 2. Opus M2 + Astra H-04 / Opus M1 LIVE TEST: uppercase UUID scope + receipt idempotency +
      //    merged acquireLocks with uppercase UUIDs and unscaled numeric ("1" vs "1.00")!
      const lockShape = outputShape({ firstCount: codecs.integer, secondCount: codecs.integer });
      const lockAndReceipt = await withScope(
        web,
        asTenant(TENANT_A.toUpperCase(), USER_A.toUpperCase()),
        {
          operation: "r2.h04_merged_locks",
          idempotency: () => ({ key: "idem-upper-uuid", canonicalInput: { t: TENANT_A } }),
          output: lockShape,
        },
        async (tx) => {
          const [r1, r2] = await acquireLocks(
            tx,
            [
              {
                kind: "rows",
                table: "items",
                keys: [{ id: ROW_1.toUpperCase(), amount: "1" }],
                keyCodecs: { id: codecs.uuid, amount: codecs.numeric },
                returning: { id: codecs.uuid, label: codecs.text },
              },
              {
                kind: "rows",
                table: "items",
                keys: [{ id: ROW_2.toUpperCase(), amount: "2.5" }],
                keyCodecs: { id: codecs.uuid, amount: codecs.numeric },
                returning: { id: codecs.uuid, amount: codecs.numeric },
              },
            ],
            r2Overlay,
          );
          expect(r1.rows).toEqual([{ id: ROW_1, label: "first" }]);
          expect(r2.rows).toEqual([{ id: ROW_2, amount: "2.50" }]);
          return { firstCount: r1.rows.length, secondCount: r2.rows.length };
        },
      );
      expect(lockAndReceipt.status).toBe("applied");

      // 3. Astra H-03 / Opus M7 LIVE TEST: coalescing queue with maxAttempts: 1 invalidated during
      //    processing resets attempts = 0 on requeue so rev 2 IS claimed and completed, while
      //    lease_epoch stays strictly monotonic!
      const tileQueue = defineQueue({
        table: "tile_dirty",
        primaryKey: ["rx", "ry"],
        mode: "coalescing",
        revColumn: "dirty_rev",
        leaseEpochColumn: "lease_epoch",
        columns: {
          rx: codecs.integer,
          ry: codecs.integer,
          dirty_rev: codecs.bigint,
          attempts: codecs.integer,
          lease_epoch: codecs.bigint,
        },
      });
      const claim1 = await claimQueueBatch(worker, tileQueue, {
        scope: asSystem("tile-worker"),
        limit: 5,
        leaseSeconds: 60,
        maxAttempts: 1,
        unsafeAllowRevisionBlindMaxAttempts: true,
      });
      expect(claim1.items).toHaveLength(1);
      const item1 = claim1.items[0];
      expect(item1?.dirty_rev).toBe(1n);
      expect(item1?.attempts).toBe(1);
      expect(item1?.lease_epoch).toBe(1n);

      // Producer bumps dirty_rev to 2 while worker is processing rev 1
      await admin.query("UPDATE public.tile_dirty SET dirty_rev = 2 WHERE rx = 10 AND ry = 20");

      const done1 = await completeCoalescingItem(worker, tileQueue, {
        scope: asSystem("tile-worker"),
        key: { rx: 10, ry: 20 },
        claimedRev: 1n,
        expectedLeaseEpoch: 1n,
      });
      expect(done1.found).toBe(true);
      expect(done1.requeued).toBe(true);

      // Rev 2 MUST be claimable even with maxAttempts: 1, and lease_epoch MUST advance to 2!
      const claim2 = await claimQueueBatch(worker, tileQueue, {
        scope: asSystem("tile-worker"),
        limit: 5,
        leaseSeconds: 60,
        maxAttempts: 1,
        unsafeAllowRevisionBlindMaxAttempts: true,
      });
      expect(claim2.items).toHaveLength(1);
      expect(claim2.items[0]?.dirty_rev).toBe(2n);
      expect(claim2.items[0]?.attempts).toBe(1);
      expect(claim2.items[0]?.lease_epoch).toBe(2n);

      const done2 = await completeCoalescingItem(worker, tileQueue, {
        scope: asSystem("tile-worker"),
        key: { rx: 10, ry: 20 },
        claimedRev: 2n,
        expectedLeaseEpoch: 2n,
      });
      expect(done2.found).toBe(true);
      expect(done2.requeued).toBe(false);

      // 4. Opus H2 + Astra M-04 LIVE TEST: verifyOverlay catches TRUNCATE/TRIGGER/REFERENCES
      //    (including column-level REFERENCES) and non-deferred setInvariant trigger!
      const cleanSnap = await introspectCatalogRaw(admin);
      const cleanOv = verifyOverlay(cleanSnap, r2Overlay);
      expect(cleanOv.ok, JSON.stringify(cleanOv.errors)).toBe(true);

      const h2Conn = await admin.connect();
      try {
        await h2Conn.query("BEGIN ISOLATION LEVEL REPEATABLE READ");
        await h2Conn.query("SET LOCAL ROLE migrator");
        await h2Conn.query("GRANT TRUNCATE, TRIGGER ON TABLE public.items TO app_web;");
        await h2Conn.query("GRANT REFERENCES (id) ON TABLE public.ledger_lines TO app_web;");
        await h2Conn.query(`
          DROP TRIGGER ledger_lines_balanced_trg ON public.ledger_lines;
          CREATE TRIGGER ledger_lines_balanced_trg
            AFTER INSERT ON public.ledger_lines
            FOR EACH ROW EXECUTE FUNCTION app.check_ledger_balanced();
        `);
        const badOvSnap = await introspectCatalogRaw(h2Conn);
        const badOv = verifyOverlay(badOvSnap, r2Overlay);
        expect(badOv.ok).toBe(false);
        expect(
          badOv.errors.some(
            (e) =>
              e.code === "FORBIDDEN_RUNTIME_PRIVILEGE" &&
              e.object === "table:public.items:app_web" &&
              e.message.includes("TRUNCATE") &&
              e.message.includes("TRIGGER"),
          ),
        ).toBe(true);
        expect(
          badOv.errors.some(
            (e) =>
              e.code === "FORBIDDEN_RUNTIME_PRIVILEGE" &&
              e.object === "table:public.ledger_lines:app_web" &&
              e.message.includes("REFERENCES"),
          ),
        ).toBe(true);
        expect(badOv.errors.some((e) => e.code === "SET_INVARIANT_NOT_DEFERRED")).toBe(true);
        await h2Conn.query("ROLLBACK");
      } finally {
        h2Conn.release();
      }

      // 5. Astra H-05, H-06, M-02, M-03 + Opus M4, M5 LIVE TEST:
      //    UNLOGGED persistence drift, partition-local CHECK & UNIQUE INDEX drift,
      //    PG 18 compatible ADD COLUMN NOT NULL DEFAULT, exact column-order drift,
      //    view write-privilege drift, and table rewrite-rule detection!
      await admin.query(`
        SET ROLE migrator;
        CREATE TABLE public.part_events (
          id integer NOT NULL,
          region text NOT NULL,
          amount integer NOT NULL
        ) PARTITION BY LIST (region);
        CREATE TABLE public.part_events_us PARTITION OF public.part_events FOR VALUES IN ('us');
        ALTER TABLE public.part_events_us ADD CONSTRAINT part_us_amount_pos CHECK (amount >= 0);
        CREATE UNIQUE INDEX part_us_id_uniq ON public.part_events_us (id);
        ALTER TABLE public.part_events ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.part_events FORCE ROW LEVEL SECURITY;
        ALTER TABLE public.part_events_us ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.part_events_us FORCE ROW LEVEL SECURITY;
        CREATE VIEW public.items_view WITH (security_invoker = true) AS
          SELECT tenant_id, id, label FROM public.items;
        GRANT SELECT ON public.items_view TO app_web;
        RESET ROLE;
      `);
      const refSnap = await introspectCatalogRaw(admin);

      const driftConn = await admin.connect();
      try {
        await driftConn.query("BEGIN ISOLATION LEVEL REPEATABLE READ");
        await driftConn.query("SET LOCAL ROLE migrator");
        await driftConn.query(`
          ALTER TABLE public.part_events_us DROP CONSTRAINT part_us_amount_pos;
          DROP INDEX public.part_us_id_uniq;
          GRANT UPDATE ON public.items_view TO app_web;
          CREATE RULE sneak_rule AS ON INSERT TO public.items DO ALSO NOTHING;
          ALTER TABLE public.items ADD COLUMN retries integer NOT NULL DEFAULT 0;
        `);
        const liveSnap = await introspectCatalogRaw(driftConn);

        // Exact diff catches missing partition-local constraint & unique index, view write drift, and extra rule
        const exactDiff = diffCatalogSnapshots(liveSnap, refSnap, { mode: "exact" });
        const exactCodes = new Set(exactDiff.errors.map((e) => e.code));
        expect(exactCodes.has("MISSING_CONSTRAINT")).toBe(true);
        expect(exactCodes.has("MISSING_INDEX")).toBe(true);
        expect(exactCodes.has("VIEW_WRITE_PRIVILEGE_DRIFT")).toBe(true);
        expect(exactCodes.has("EXTRA_RULE")).toBe(true);

        // Astra M-02: PG 18 `ADD COLUMN retries integer NOT NULL DEFAULT 0` MUST NOT trigger
        // INCOMPATIBLE_EXTRA_CONSTRAINT in compatible mode!
        await driftConn.query("ROLLBACK");

        await driftConn.query("BEGIN ISOLATION LEVEL REPEATABLE READ");
        await driftConn.query("SET LOCAL ROLE migrator");
        await driftConn.query(
          "ALTER TABLE public.items ADD COLUMN retries integer NOT NULL DEFAULT 0;",
        );
        const expandSnap = await introspectCatalogRaw(driftConn);
        const compatExpand = diffCatalogSnapshots(expandSnap, refSnap, { mode: "compatible" });
        expect(compatExpand.ok, JSON.stringify(compatExpand.errors)).toBe(true);
        await driftConn.query("ROLLBACK");
      } finally {
        driftConn.release();
      }

      // Astra H-05 (persistence drift) + Astra M-03 (exact column order drift)
      const unloggedLive = {
        ...refSnap,
        tables: refSnap.tables.map((t) =>
          t.name === "items" ? { ...t, persistence: "u" as const } : t,
        ),
        columns: [
          ...refSnap.columns.filter((c) => c.table !== "items"),
          ...refSnap.columns.filter((c) => c.table === "items").reverse(),
        ],
      };
      const persistExact = diffCatalogSnapshots(unloggedLive, refSnap, { mode: "exact" });
      expect(persistExact.errors.some((e) => e.code === "TABLE_PERSISTENCE_DRIFT")).toBe(true);
      expect(persistExact.errors.some((e) => e.code === "COLUMN_ORDER_DRIFT")).toBe(true);
      const persistCompat = diffCatalogSnapshots(unloggedLive, refSnap, { mode: "compatible" });
      expect(persistCompat.errors.some((e) => e.code === "TABLE_PERSISTENCE_DRIFT")).toBe(true);
      expect(persistCompat.errors.some((e) => e.code === "COLUMN_ORDER_DRIFT")).toBe(false);

      // Astra M-13 LIVE TEST: dropping clone A, creating clone B with the SAME name, and calling
      // A.drop() again MUST NOT terminate or drop clone B!
      const sharedName = `pgc_r2_reuse_${process.pid}`;
      const cloneA = await cloneTemplateDatabase(tpl as TemplateDatabaseHandle, sharedName);
      await cloneA.drop();
      const cloneB = await cloneTemplateDatabase(tpl as TemplateDatabaseHandle, sharedName);
      try {
        // Repeated teardown on stale handle A is a no-op bound to A's original OID.
        await cloneA.drop();
        const checkB = createPgDriver({
          connectionString: buildConnectionUrl(adminUrl, { database: cloneB.dbName }),
          max: 1,
        });
        try {
          const ping = await checkB.query<{ readonly ok: string }>("SELECT 'alive' AS ok");
          expect(ping.rows[0]?.ok).toBe("alive");
        } finally {
          await checkB.close();
        }
      } finally {
        await cloneB.drop();
      }
    } finally {
      await Promise.allSettled([admin.close(), web.close(), worker.close()]);
      await clone.drop();
    }
  }, 60_000);
});
