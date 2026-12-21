/**
 * Core invariant: Unit + live PostgreSQL 18.7 proof for Graph-free overlay lock
 * planning (`planOverlayLockOrder`), pure SQL compilation (`compileOverlayLock`),
 * and composable execution (`acquireLocks`) using only `emitKernelBootstrapSql`,
 * plain SQL tables (`accounts`, `wallets`), `defineOverlay`, `withScope`, and
 * `@pgcanon/kernel/testing` (zero `defineGraph`).
 */

import {
  asSystem,
  asTenant,
  codecs,
  createPgDriver,
  isPgCanonInvariantError,
  type PgDriver,
} from "@pgcanon/core";
import {
  acquireLocks,
  compileOverlayLock,
  type OverlayLockRequest,
  planOverlayLockOrder,
  withScope,
} from "@pgcanon/tx";
import { defineOverlay, emitKernelBootstrapSql } from "@pgcanon/verify";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";
import {
  type ClonedDatabaseHandle,
  cloneTemplateDatabase,
  createBarrier,
  getBackendPid,
  inspectActiveLocks,
  prepareTemplateDatabase,
  type TemplateDatabaseHandle,
  waitUntilBlockedBy,
} from "../src/testing/index.js";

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

const TENANT_A = "01960000-0000-7000-8000-000000000a01";
const TENANT_B = "01960000-0000-7000-8000-000000000b01";
const USER_A = "01960000-0000-7000-8000-000000000a11";
const ACCOUNT_A = "01960000-0000-7000-8000-000000000a21";
const ACCOUNT_B = "01960000-0000-7000-8000-000000000b21";
const WALLET_A = "01960000-0000-7000-8000-000000000a31";
const WALLET_B = "01960000-0000-7000-8000-000000000a32";
const WALLET_OTHER = "01960000-0000-7000-8000-000000000b31";

const WALLET_OVERLAY = defineOverlay({
  tables: {
    accounts: { scope: { kind: "tenant" }, lifecycle: { kind: "mutable" } },
    wallets: { scope: { kind: "tenant" }, lifecycle: { kind: "mutable" } },
  },
  lockOrder: [["accounts", "wallets"]],
});

const PLAIN_SCHEMA_SQL = `
SET ROLE migrator;

CREATE TABLE public.tenant_members (
  tenant_id uuid NOT NULL,
  user_id uuid NOT NULL,
  role text NOT NULL,
  PRIMARY KEY (tenant_id, user_id)
);

CREATE TABLE public.accounts (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  name text NOT NULL,
  balance bigint NOT NULL DEFAULT 0,
  PRIMARY KEY (tenant_id, id)
);

CREATE TABLE public.wallets (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  account_id uuid NOT NULL,
  label text NOT NULL,
  balance bigint NOT NULL DEFAULT 0,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, account_id) REFERENCES public.accounts (tenant_id, id)
);

ALTER TABLE public.accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.accounts FORCE ROW LEVEL SECURITY;
CREATE POLICY accounts_tenant_read ON public.accounts
  FOR ALL TO app_web
  USING (tenant_id = app.current_tenant_id())
  WITH CHECK (tenant_id = app.current_tenant_id());
CREATE POLICY accounts_scope_ceiling ON public.accounts
  AS RESTRICTIVE FOR ALL TO app_web
  USING (app.scope_kind() = 'tenant' AND app.web_scope_proven())
  WITH CHECK (app.scope_kind() = 'tenant' AND app.web_scope_proven());

ALTER TABLE public.wallets ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.wallets FORCE ROW LEVEL SECURITY;
CREATE POLICY wallets_tenant_read ON public.wallets
  FOR ALL TO app_web
  USING (tenant_id = app.current_tenant_id())
  WITH CHECK (tenant_id = app.current_tenant_id());
CREATE POLICY wallets_scope_ceiling ON public.wallets
  AS RESTRICTIVE FOR ALL TO app_web
  USING (app.scope_kind() = 'tenant' AND app.web_scope_proven())
  WITH CHECK (app.scope_kind() = 'tenant' AND app.web_scope_proven());

REVOKE ALL ON TABLE public.tenant_members, public.accounts, public.wallets FROM PUBLIC;
GRANT SELECT ON TABLE public.tenant_members TO invariant_owner;
GRANT SELECT, INSERT, UPDATE ON TABLE public.accounts, public.wallets TO app_web;

CREATE OR REPLACE FUNCTION app.enter_tenant_user(
  p_tenant_id uuid,
  p_user_id uuid,
  p_required_roles text[] DEFAULT NULL
)
RETURNS TABLE (now_utc text, actor_role text)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, app, pg_temp
AS $$
DECLARE
  v_role text;
BEGIN
  IF app.web_scope_pinned() OR app.system_scope_pinned() OR app.web_scope_proven() OR app.scope_kind() = 'system' THEN
    RAISE EXCEPTION 'SCOPE_ALREADY_ENTERED: transaction already pinned to a verified scope' USING ERRCODE = 'PGC01';
  END IF;

  SELECT tm.role
    INTO v_role
    FROM public.tenant_members tm
   WHERE tm.tenant_id = p_tenant_id
     AND tm.user_id = p_user_id;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Tenant not found' USING ERRCODE = 'P0002';
  END IF;

  IF p_required_roles IS NOT NULL AND NOT coalesce(v_role = ANY(p_required_roles), false) THEN
    RAISE EXCEPTION 'Role % does not satisfy required roles', v_role USING ERRCODE = '42501';
  END IF;

  PERFORM pg_catalog.pg_advisory_xact_lock_shared(1885823794, pg_catalog.pg_backend_pid());
  PERFORM pg_catalog.set_config('app.scope_kind', 'tenant', true);
  PERFORM pg_catalog.set_config('app.tenant_id', p_tenant_id::text, true);
  PERFORM pg_catalog.set_config('app.user_id', p_user_id::text, true);
  PERFORM pg_catalog.set_config('app.actor_role', v_role, true);
  PERFORM pg_catalog.set_config('app.invite_id', '', true);
  PERFORM pg_catalog.set_config('app.share_resource_id', '', true);
  PERFORM pg_catalog.set_config('app.system_actor', '', true);
  PERFORM pg_catalog.set_config('app.system_audit_id', '', true);
  PERFORM pg_catalog.set_config('app.system_tx_proof', '', true);
  PERFORM pg_catalog.set_config('app.web_scope_proof', app._web_scope_mac(), true);

  RETURN QUERY
  SELECT app.canonical_instant(pg_catalog.transaction_timestamp()), v_role;
END;
$$;

RESET ROLE;
ALTER FUNCTION app.enter_tenant_user(uuid, uuid, text[]) OWNER TO invariant_owner;
REVOKE ALL ON FUNCTION app.enter_tenant_user(uuid, uuid, text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.enter_tenant_user(uuid, uuid, text[]) TO app_web;
`;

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

const runtimeForA = {
  scopeKind: "tenant" as const,
  tenantId: TENANT_A,
  userId: USER_A,
};

describe("overlay-locks — pure planner and SQL compiler", () => {
  it("orders advisory locks before row locks and respects lockOrder + counterOnAnchor + tie-breaking", () => {
    const overlay = defineOverlay({
      defaultSchema: "app_data",
      tables: {
        accounts: { scope: { kind: "tenant" } },
        wallets: { scope: { kind: "tenant" } },
        memberships: { scope: { kind: "tenant" } },
        ledger_entries: { scope: { kind: "tenant" } },
      },
      lockOrder: [["accounts", "wallets"]],
      invariants: [
        {
          kind: "counterOnAnchor",
          name: "wallet_entries_count",
          anchorTable: "wallets",
          counterColumn: "entry_count",
          sourceTable: "ledger_entries",
          ownerRole: "invariant_owner",
          triggerName: "tr_wallet_entries",
          constraintName: "chk_wallet_entries",
          readPredicateSql: "entry_count >= 0",
          recomputeSql: "SELECT 1",
        },
      ],
    });

    const requests: readonly OverlayLockRequest[] = [
      {
        kind: "rows",
        table: "zebra_untracked",
        keys: [{ id: "z1" }],
        keyCodecs: { id: codecs.text },
      },
      {
        kind: "rows",
        table: "ledger_entries",
        keys: [{ id: "e1" }],
        keyCodecs: { id: codecs.text },
      },
      { kind: "rows", table: "wallets", keys: [{ id: "w2" }], keyCodecs: { id: codecs.text } },
      { kind: "advisory", key: "ns:b" },
      {
        kind: "rows",
        table: "app_data.wallets",
        keys: [{ id: "w1" }],
        keyCodecs: { id: codecs.text },
      },
      { kind: "rows", table: "accounts", keys: [{ id: "a1" }], keyCodecs: { id: codecs.text } },
      { kind: "advisory", key: "ns:a" },
      {
        kind: "rows",
        table: "alpha_untracked",
        keys: [{ id: "u1" }],
        keyCodecs: { id: codecs.text },
      },
      { kind: "rows", table: "wallets", keys: [{ id: "w1" }], keyCodecs: { id: codecs.text } },
    ];

    const planned = planOverlayLockOrder(requests, overlay);
    expect(planned.map((p) => p.originalIndex)).toEqual([
      6, // advisory ns:a
      3, // advisory ns:b
      5, // accounts (rank before wallets via lockOrder)
      4, // app_data.wallets w1 (earlier originalIndex than 8)
      8, // wallets w1
      2, // wallets w2 (tie-break by canonical JSON key after w1)
      1, // ledger_entries (after wallets via counterOnAnchor)
      7, // alpha_untracked (outside overlay, sorted by qualified name)
      0, // zebra_untracked
    ]);
  });

  it("fails closed with PGCANON_LOCK_ORDER_CYCLE on explicit lockOrder cycles and self-loops", () => {
    const cycleSpec = {
      tables: {
        a: { scope: { kind: "tenant" as const } },
        b: { scope: { kind: "tenant" as const } },
        c: { scope: { kind: "tenant" as const } },
      },
      lockOrder: [
        ["a", "b"],
        ["b", "c"],
        ["c", "a"],
      ] as readonly (readonly [string, string])[],
    };
    expectInvariantCode(() => defineOverlay(cycleSpec), "PGCANON_LOCK_ORDER_CYCLE");
    expectInvariantCode(
      () =>
        planOverlayLockOrder([], {
          spec: cycleSpec,
          tables: new Map([
            ["public.a", { scope: { kind: "tenant" } }],
            ["public.b", { scope: { kind: "tenant" } }],
            ["public.c", { scope: { kind: "tenant" } }],
          ]),
          ignoreTables: new Set(),
        }),
      "PGCANON_LOCK_ORDER_CYCLE",
    );

    const selfLoopSpec = {
      tables: {
        a: { scope: { kind: "tenant" as const } },
      },
      lockOrder: [["a", "a"]] as readonly (readonly [string, string])[],
    };
    expectInvariantCode(() => defineOverlay(selfLoopSpec), "PGCANON_LOCK_ORDER_CYCLE");
    expectInvariantCode(
      () =>
        planOverlayLockOrder([], {
          spec: selfLoopSpec,
          tables: new Map([["public.a", { scope: { kind: "tenant" } }]]),
          ignoreTables: new Set(),
        }),
      "PGCANON_LOCK_ORDER_CYCLE",
    );

    // Explicit lockOrder contradicting a counterOnAnchor edge fails closed (prevents trigger deadlocks).
    const conflictSpec = {
      tables: {
        accounts: { scope: { kind: "tenant" as const } },
        wallets: { scope: { kind: "tenant" as const } },
      },
      lockOrder: [["accounts", "wallets"]] as readonly (readonly [string, string])[],
      invariants: [
        {
          kind: "counterOnAnchor" as const,
          name: "conflicting_anchor",
          anchorTable: "wallets",
          counterColumn: "acct_count",
          sourceTable: "accounts",
          ownerRole: "invariant_owner",
          triggerName: "tr_conflict",
          constraintName: "chk_conflict",
          readPredicateSql: "acct_count >= 0",
          recomputeSql: "SELECT 1",
        },
      ],
    };
    expectInvariantCode(() => defineOverlay(conflictSpec), "PGCANON_LOCK_ORDER_CONFLICT");
    expectInvariantCode(
      () =>
        planOverlayLockOrder([], {
          spec: conflictSpec,
          tables: new Map([
            ["public.accounts", { scope: { kind: "tenant" } }],
            ["public.wallets", { scope: { kind: "tenant" } }],
          ]),
          ignoreTables: new Set(),
        }),
      "PGCANON_LOCK_ORDER_CONFLICT",
    );
  });

  it("compiles advisory locks and validates empty keys and custom labels", () => {
    const compiled = compileOverlayLock(
      { kind: "advisory", key: "billing:invoice:42", label: "invoice_guard" },
      { operation: "pay" },
    );
    expect(compiled.isNoop).toBe(false);
    expect(compiled.sql).toBe(
      "/* pgcanon:op=pay.invoice_guard */\nSELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended($1::text, 0))",
    );
    expect(compiled.params).toEqual(["billing:invoice:42"]);
    expect(compiled.returnCodecs).toEqual({});

    expectInvariantCode(
      () => compileOverlayLock({ kind: "advisory", key: "" }),
      "PGCANON_EMPTY_ADVISORY_KEY",
    );
  });

  it('emits COLLATE "C" strictly on text/varchar keys and never on uuid/integer/bigint', () => {
    const textCompiled = compileOverlayLock({
      kind: "rows",
      table: "items",
      keys: [{ code: "b" }, { code: "a" }],
      keyCodecs: { code: codecs.text },
    });
    expect(textCompiled.sql).toContain('ORDER BY t."code" COLLATE "C" ASC');

    const varcharCompiled = compileOverlayLock({
      kind: "rows",
      table: "items",
      keys: [{ code: "b" }, { code: "a" }],
      keyCodecs: { code: codecs.enum("a", "b") },
    });
    expect(varcharCompiled.sql).toContain('ORDER BY t."code" COLLATE "C" ASC');

    const nonTextCompiled = compileOverlayLock({
      kind: "rows",
      table: "items",
      keys: [
        { id: WALLET_B, seq: 2, amount: 20n },
        { id: WALLET_A, seq: 1, amount: 10n },
      ],
      keyCodecs: { id: codecs.uuid, seq: codecs.integer, amount: codecs.bigint },
    });
    expect(nonTextCompiled.sql).not.toContain('COLLATE "C"');
    expect(nonTextCompiled.sql).toContain('ORDER BY t."amount" ASC, t."id" ASC, t."seq" ASC');
    expect(nonTextCompiled.sql).toContain("WHERE EXISTS (");
    expect(nonTextCompiled.sql).toContain("FROM unnest($1::bigint[], $2::uuid[], $3::integer[])");
  });

  it("auto-injects tenant_id (and custom tenantKey) and fails closed on tenant mismatch", () => {
    const compiled = compileOverlayLock(
      {
        kind: "rows",
        table: "wallets",
        keys: [{ id: WALLET_B }, { id: WALLET_A }, { id: WALLET_B }],
        keyCodecs: { id: codecs.uuid },
        returning: { id: codecs.uuid, balance: codecs.bigint },
      },
      {
        overlay: WALLET_OVERLAY,
        scope: asTenant(TENANT_A, USER_A),
        runtime: runtimeForA,
        operation: "transfer",
      },
    );
    const reversed = compileOverlayLock(
      {
        kind: "rows",
        table: "wallets",
        keys: [{ id: WALLET_A }, { id: WALLET_B }],
        keyCodecs: { id: codecs.uuid },
        returning: { id: codecs.uuid, balance: codecs.bigint },
      },
      {
        overlay: WALLET_OVERLAY,
        scope: asTenant(TENANT_A, USER_A),
        runtime: runtimeForA,
        operation: "transfer",
      },
    );

    // Deduplicated and deterministically sorted: identical SQL + params regardless of input order.
    expect(compiled.sql).toBe(reversed.sql);
    expect(compiled.params).toEqual(reversed.params);
    expect(compiled.sql).toContain("/* pgcanon:op=transfer.lock.wallets */");
    expect(compiled.sql).toContain("unnest($1::uuid[], $2::uuid[])");
    expect(compiled.params).toEqual([
      [WALLET_A, WALLET_B],
      [TENANT_A, TENANT_A],
    ]);
    expect(Object.keys(compiled.returnCodecs)).toEqual(["id", "balance"]);

    // Caller-supplied mismatched tenant_id fails closed.
    expectInvariantCode(
      () =>
        compileOverlayLock(
          {
            kind: "rows",
            table: "wallets",
            keys: [{ tenant_id: TENANT_B, id: WALLET_A }],
            keyCodecs: { tenant_id: codecs.uuid, id: codecs.uuid },
          },
          {
            overlay: WALLET_OVERLAY,
            scope: asTenant(TENANT_A, USER_A),
            runtime: runtimeForA,
          },
        ),
      "PGCANON_TENANT_MISMATCH",
    );

    // Custom tenantKey ("id") on tenant root table.
    const rootOverlay = defineOverlay({
      tables: { tenants: { scope: { kind: "tenant", tenantKey: "id" } } },
    });
    const rootCompiled = compileOverlayLock(
      { kind: "rows", table: "tenants", keys: [{}], keyCodecs: {} },
      { overlay: rootOverlay, scope: asTenant(TENANT_A, USER_A), runtime: runtimeForA },
    );
    expect(rootCompiled.sql).toContain('WHERE t."id" = $1::uuid');
    expect(rootCompiled.params).toEqual([TENANT_A]);
    expectInvariantCode(
      () =>
        compileOverlayLock(
          {
            kind: "rows",
            table: "tenants",
            keys: [{ id: TENANT_B }],
            keyCodecs: { id: codecs.uuid },
          },
          { overlay: rootOverlay, scope: asTenant(TENANT_A, USER_A), runtime: runtimeForA },
        ),
      "PGCANON_TENANT_MISMATCH",
    );

    // Sink table enforces tenant_id ONLY when scope.tenantKey is explicitly declared.
    const tenantSinkOverlay = defineOverlay({
      tables: { outbox: { scope: { kind: "sink", tenantKey: "tenant_id" } } },
    });
    const sinkCompiled = compileOverlayLock(
      { kind: "rows", table: "outbox", keys: [{ id: WALLET_A }], keyCodecs: { id: codecs.uuid } },
      { overlay: tenantSinkOverlay, scope: asTenant(TENANT_A, USER_A), runtime: runtimeForA },
    );
    expect(sinkCompiled.params).toEqual([WALLET_A, TENANT_A]);

    // Global sink without tenantKey never fabricates an undeclared tenant_id predicate.
    const globalSinkOverlay = defineOverlay({
      tables: { outbox: { scope: { kind: "sink" } } },
    });
    const globalSinkCompiled = compileOverlayLock(
      { kind: "rows", table: "outbox", keys: [{ id: WALLET_A }], keyCodecs: { id: codecs.uuid } },
      {
        overlay: globalSinkOverlay,
        scope: asSystem("worker").forTenant(TENANT_A, "sink-lock"),
        runtime: runtimeForA,
      },
    );
    expect(globalSinkCompiled.sql).not.toContain("tenant_id");
    expect(globalSinkCompiled.params).toEqual([WALLET_A]);

    // Worker scope has no tenantId, so tenant_id is not auto-injected.
    const workerCompiled = compileOverlayLock(
      { kind: "rows", table: "wallets", keys: [{ id: WALLET_A }], keyCodecs: { id: codecs.uuid } },
      {
        overlay: WALLET_OVERLAY,
        scope: asSystem("job"),
        runtime: { actor: "job" },
      },
    );
    expect(workerCompiled.sql).toContain('WHERE t."id" = $1::uuid');
    expect(workerCompiled.params).toEqual([WALLET_A]);
  });

  it("enforces empty keys, allowEmpty, lock strengths, schema conflicts, and key validation", () => {
    expectInvariantCode(
      () => compileOverlayLock({ kind: "rows", table: "wallets", keys: [], keyCodecs: {} }),
      "PGCANON_EMPTY_LOCK_KEYS",
    );

    const noop = compileOverlayLock({
      kind: "rows",
      table: "wallets",
      keys: [],
      keyCodecs: {},
      allowEmpty: true,
    });
    expect(noop).toEqual({ sql: "", params: [], returnCodecs: {}, isNoop: true });

    expectInvariantCode(
      () =>
        compileOverlayLock({
          kind: "rows",
          table: "wallets",
          keys: [{ id: WALLET_A }],
          keyCodecs: { id: codecs.uuid },
          strength: "FOR INVALID" as never,
        }),
      "PGCANON_INVALID_LOCK_STRENGTH",
    );

    for (const strength of [
      "FOR NO KEY UPDATE",
      "FOR UPDATE",
      "FOR SHARE",
      "FOR KEY SHARE",
      "FOR NO KEY UPDATE SKIP LOCKED",
      "FOR UPDATE SKIP LOCKED",
      "FOR NO KEY UPDATE NOWAIT",
      "FOR UPDATE NOWAIT",
      "FOR SHARE NOWAIT",
      "FOR KEY SHARE NOWAIT",
    ] as const) {
      const compiled = compileOverlayLock({
        kind: "rows",
        table: "wallets",
        keys: [{ id: WALLET_A }],
        keyCodecs: { id: codecs.uuid },
        strength,
      });
      expect(compiled.sql.endsWith(`  ${strength}`)).toBe(true);
    }

    expectInvariantCode(
      () =>
        compileOverlayLock({
          kind: "rows",
          table: "other.wallets",
          schema: "public",
          keys: [{ id: WALLET_A }],
          keyCodecs: { id: codecs.uuid },
        }),
      "PGCANON_SCHEMA_CONFLICT",
    );

    expectInvariantCode(
      () =>
        compileOverlayLock({
          kind: "rows",
          table: "wallets",
          keys: [{ id: null }],
          keyCodecs: { id: codecs.uuid },
        }),
      "PGCANON_INVALID_LOCK_KEY",
    );

    expectInvariantCode(
      () =>
        compileOverlayLock({
          kind: "rows",
          table: "wallets",
          keys: [{ id: WALLET_A }],
          keyCodecs: { id: codecs.uuid },
          orderBy: ["missing"],
        }),
      "PGCANON_INVALID_LOCK_KEY",
    );

    expectInvariantCode(
      () =>
        compileOverlayLock({
          kind: "rows",
          table: "wallets",
          keys: [{ id: WALLET_A }],
          keyCodecs: { id: codecs.uuid },
          returning: {},
        }),
      "PGCANON_INVALID_LOCK_KEY",
    );
  });

  it("acquireLocks compiles every lock before issuing any SQL", async () => {
    const issuedSql: string[] = [];
    const fakeTx = {
      scope: asTenant(TENANT_A, USER_A),
      runtime: runtimeForA,
      async query(sql: string) {
        issuedSql.push(sql);
        return { rows: [], rowCount: 0, command: "SELECT" };
      },
    } as never;

    await expectAsyncInvariantCode(
      () =>
        acquireLocks(
          fakeTx,
          [
            { kind: "advisory", key: "ok:key" },
            {
              kind: "rows",
              table: "wallets",
              keys: [{ tenant_id: TENANT_B, id: WALLET_A }],
              keyCodecs: { tenant_id: codecs.uuid, id: codecs.uuid },
            },
          ],
          WALLET_OVERLAY,
        ),
      "PGCANON_TENANT_MISMATCH",
    );
    expect(issuedSql).toEqual([]);
  });
});

describe("overlay-locks — live PostgreSQL 18.7 concurrency proof (no defineGraph)", () => {
  let template: TemplateDatabaseHandle;
  let clone: ClonedDatabaseHandle;
  let web: PgDriver;
  let migrator: PgDriver;

  beforeAll(async () => {
    const cfg = inject("pgTestConfig");
    const bootstrapSql = emitKernelBootstrapSql({
      createRoles: false,
      pinRoleSettings: false,
      includeSystemTables: false,
      managePublicSchema: true,
    });
    template = await prepareTemplateDatabase({
      adminUrl: cfg.adminUrl,
      templateName: `pgc_ovl_tpl_${process.pid}`,
      migratorPassword: "pgcanon_migrator",
      connectRoles: ["migrator", "app_web", "app_worker"],
      migrations: [
        { name: "0001_kernel_bootstrap.sql", sql: bootstrapSql, runAs: "admin" },
        { name: "0002_accounts_wallets.sql", sql: PLAIN_SCHEMA_SQL, runAs: "admin" },
      ],
    });
    clone = await cloneTemplateDatabase(template, `pgc_ovl_run_${process.pid}`);
    web = createPgDriver({
      connectionString: clone.urlFor("app_web", "pgcanon_app_web"),
      max: 6,
      applicationName: "overlay_locks_web",
    });
    migrator = createPgDriver({
      connectionString: clone.urlFor("migrator", "pgcanon_migrator"),
      max: 2,
      applicationName: "overlay_locks_obs",
    });

    await migrator.query(
      `INSERT INTO public.tenant_members (tenant_id, user_id, role) VALUES ($1::uuid, $2::uuid, 'owner')`,
      [TENANT_A, USER_A],
    );
    await migrator.query(
      `INSERT INTO public.accounts (tenant_id, id, name, balance) VALUES
         ($1::uuid, $2::uuid, 'Operating', 1500),
         ($3::uuid, $4::uuid, 'Other', 999)`,
      [TENANT_A, ACCOUNT_A, TENANT_B, ACCOUNT_B],
    );
    await migrator.query(
      `INSERT INTO public.wallets (tenant_id, id, account_id, label, balance) VALUES
         ($1::uuid, $2::uuid, $3::uuid, 'Wallet A', 1000),
         ($1::uuid, $4::uuid, $3::uuid, 'Wallet B', 500),
         ($5::uuid, $6::uuid, $7::uuid, 'Wallet Other', 999)`,
      [TENANT_A, WALLET_A, ACCOUNT_A, WALLET_B, TENANT_B, WALLET_OTHER, ACCOUNT_B],
    );
  });

  afterAll(async () => {
    await Promise.allSettled([web?.close(), migrator?.close()]);
    await clone?.drop().catch(() => {});
    await template?.drop().catch(() => {});
  });

  it("negative control: opposing raw UPDATE order with maxRetries: 0 triggers 40P01 deadlock", async () => {
    const barrier = createBarrier(2);
    const scope = asTenant(TENANT_A, USER_A);

    const tx1 = withScope(
      web,
      scope,
      { operation: "neg_ctl_1", isolation: "READ COMMITTED", maxRetries: 0 },
      async (tx) => {
        await tx.query(
          "UPDATE public.wallets SET balance = balance - 10 WHERE tenant_id = $1::uuid AND id = $2::uuid",
          [TENANT_A, WALLET_A],
        );
        await barrier.arrive();
        await tx.query(
          "UPDATE public.wallets SET balance = balance + 10 WHERE tenant_id = $1::uuid AND id = $2::uuid",
          [TENANT_A, WALLET_B],
        );
        return "ok1";
      },
    );

    const tx2 = withScope(
      web,
      scope,
      { operation: "neg_ctl_2", isolation: "READ COMMITTED", maxRetries: 0 },
      async (tx) => {
        await tx.query(
          "UPDATE public.wallets SET balance = balance - 20 WHERE tenant_id = $1::uuid AND id = $2::uuid",
          [TENANT_A, WALLET_B],
        );
        await barrier.arrive();
        await tx.query(
          "UPDATE public.wallets SET balance = balance + 20 WHERE tenant_id = $1::uuid AND id = $2::uuid",
          [TENANT_A, WALLET_A],
        );
        return "ok2";
      },
    );

    const [r1, r2] = await Promise.all([tx1, tx2]);
    const deadlocked = [r1, r2].filter(
      (r) => r.status === "rejected" && r.reason.kind === "Contended" && r.reason.code === "40P01",
    );
    expect(deadlocked.length).toBe(1);

    // Reset balances cleanly for subsequent tests.
    await migrator.query(
      `UPDATE public.wallets SET balance = CASE WHEN id = $1::uuid THEN 1000 ELSE 500 END
        WHERE tenant_id = $2::uuid`,
      [WALLET_A, TENANT_A],
    );
  });

  it("positive proof: opposing acquireLocks orders block cleanly with zero 40P01, exact pg_locks, and declared result order", async () => {
    const scope = asTenant(TENANT_A, USER_A);
    const tx1Trace: string[] = [];
    let tx1Pid = 0;
    let tx2Pid = 0;
    let resolveTx1Locked!: () => void;
    let resolveTx2Pid!: () => void;
    let releaseTx1!: () => void;
    const tx1Locked = new Promise<void>((resolve) => {
      resolveTx1Locked = resolve;
    });
    const tx2Ready = new Promise<void>((resolve) => {
      resolveTx2Pid = resolve;
    });
    const tx1Gate = new Promise<void>((resolve) => {
      releaseTx1 = resolve;
    });

    // Tx 1 passes [wallets, accounts] in inverted order; overlay.lockOrder locks accounts first!
    const tx1Promise = withScope(
      web,
      scope,
      {
        operation: "pos_tx1",
        isolation: "READ COMMITTED",
        maxRetries: 0,
        onTrace: (ev) => {
          if (ev.phase === "body") tx1Trace.push(ev.sql);
        },
      },
      async (tx) => {
        tx1Pid = await getBackendPid(tx.conn);
        const locked = await acquireLocks(
          tx,
          [
            {
              kind: "rows",
              table: "wallets",
              keys: [{ id: WALLET_A }, { id: WALLET_B }],
              keyCodecs: { id: codecs.uuid },
              strength: "FOR NO KEY UPDATE",
              returning: { id: codecs.uuid, balance: codecs.bigint },
            },
            {
              kind: "rows",
              table: "accounts",
              keys: [{ id: ACCOUNT_A }],
              keyCodecs: { id: codecs.uuid },
              strength: "FOR NO KEY UPDATE",
              returning: { id: codecs.uuid, name: codecs.text },
            },
          ],
          WALLET_OVERLAY,
        );
        resolveTx1Locked();
        await tx1Gate;

        await tx.query(
          "UPDATE public.wallets SET balance = balance - 200 WHERE tenant_id = $1::uuid AND id = $2::uuid",
          [TENANT_A, WALLET_A],
        );
        await tx.query(
          "UPDATE public.wallets SET balance = balance + 200 WHERE tenant_id = $1::uuid AND id = $2::uuid",
          [TENANT_A, WALLET_B],
        );
        return locked;
      },
    );

    await tx1Locked;

    // Tx 2 passes wallets in reversed key order [WALLET_B, WALLET_A].
    const tx2Promise = withScope(
      web,
      scope,
      { operation: "pos_tx2", isolation: "READ COMMITTED", maxRetries: 0 },
      async (tx) => {
        tx2Pid = await getBackendPid(tx.conn);
        resolveTx2Pid();
        const locked = await acquireLocks(
          tx,
          [
            {
              kind: "rows",
              table: "wallets",
              keys: [{ id: WALLET_B }, { id: WALLET_A }],
              keyCodecs: { id: codecs.uuid },
              strength: "FOR NO KEY UPDATE",
              returning: { id: codecs.uuid, balance: codecs.bigint },
            },
          ],
          WALLET_OVERLAY,
        );
        await tx.query(
          "UPDATE public.wallets SET balance = balance + 100 WHERE tenant_id = $1::uuid AND id = $2::uuid",
          [TENANT_A, WALLET_A],
        );
        await tx.query(
          "UPDATE public.wallets SET balance = balance - 100 WHERE tenant_id = $1::uuid AND id = $2::uuid",
          [TENANT_A, WALLET_B],
        );
        return locked;
      },
    );

    await tx2Ready;
    const blockers = await waitUntilBlockedBy({
      observer: migrator,
      blockedPid: tx2Pid,
      expectedBlockerPid: tx1Pid,
      racingPromise: tx2Promise,
    });
    expect(blockers).toContain(tx1Pid);

    const activeLocks = await inspectActiveLocks(migrator, [tx1Pid, tx2Pid]);
    expect(
      activeLocks.some(
        (l) =>
          l.pid === tx1Pid && l.relation === "accounts" && l.mode === "RowShareLock" && l.granted,
      ),
    ).toBe(true);
    expect(
      activeLocks.some(
        (l) =>
          l.pid === tx1Pid && l.relation === "wallets" && l.mode === "RowShareLock" && l.granted,
      ),
    ).toBe(true);
    expect(activeLocks.some((l) => l.pid === tx2Pid && !l.granted)).toBe(true);

    // Verify accounts lock SQL executed before wallets lock SQL.
    const accountsSqlIdx = tx1Trace.findIndex((s) => s.includes(".lock.accounts"));
    const walletsSqlIdx = tx1Trace.findIndex((s) => s.includes(".lock.wallets"));
    expect(accountsSqlIdx).toBeGreaterThanOrEqual(0);
    expect(walletsSqlIdx).toBeGreaterThan(accountsSqlIdx);

    releaseTx1();
    const [r1, r2] = await Promise.all([tx1Promise, tx2Promise]);
    expect(r1.status).toBe("applied");
    expect(r2.status).toBe("applied");
    if (r1.status !== "applied" || r2.status !== "applied") return;

    // Results map back to caller's declared order: [wallets, accounts].
    expect(r1.value[0]).toEqual({
      kind: "rows",
      table: "wallets",
      rows: [
        { id: WALLET_A, balance: 1000n },
        { id: WALLET_B, balance: 500n },
      ],
    });
    expect(r1.value[1]).toEqual({
      kind: "rows",
      table: "accounts",
      rows: [{ id: ACCOUNT_A, name: "Operating" }],
    });
    // Tx 2 waited and read Tx 1's committed balances (800n, 700n).
    expect(r2.value[0]).toEqual({
      kind: "rows",
      table: "wallets",
      rows: [
        { id: WALLET_A, balance: 800n },
        { id: WALLET_B, balance: 700n },
      ],
    });

    // Balance conservation: 1000 - 200 + 100 = 900, 500 + 200 - 100 = 600, sum = 1500.
    const finalRows = await migrator.query<{ readonly id: string; readonly balance: string }>(
      "SELECT id::text AS id, balance::text AS balance FROM public.wallets WHERE tenant_id = $1::uuid ORDER BY id",
      [TENANT_A],
    );
    expect(finalRows.rows).toEqual([
      { id: WALLET_A, balance: "900" },
      { id: WALLET_B, balance: "600" },
    ]);
  });

  it("FOR SHARE allows concurrent readers and blocks FOR NO KEY UPDATE via pg_blocking_pids", async () => {
    const scope = asTenant(TENANT_A, USER_A);
    const readersBarrier = createBarrier(2);
    let releaseReaders!: () => void;
    const readersGate = new Promise<void>((resolve) => {
      releaseReaders = resolve;
    });
    let resolveBothReadersLocked!: () => void;
    let readersLockedCount = 0;
    const bothReadersLocked = new Promise<void>((resolve) => {
      resolveBothReadersLocked = resolve;
    });
    let resolveWriterPid!: () => void;
    const writerReady = new Promise<void>((resolve) => {
      resolveWriterPid = resolve;
    });
    const readerPids: number[] = [];
    let writerPid = 0;

    const startReader = (op: string) =>
      withScope(
        web,
        scope,
        { operation: op, isolation: "READ COMMITTED", maxRetries: 0 },
        async (tx) => {
          readerPids.push(await getBackendPid(tx.conn));
          const res = await acquireLocks(
            tx,
            [
              {
                kind: "rows",
                table: "wallets",
                keys: [{ id: WALLET_A }],
                keyCodecs: { id: codecs.uuid },
                strength: "FOR SHARE",
                returning: { id: codecs.uuid, label: codecs.text },
              },
            ],
            WALLET_OVERLAY,
          );
          // Proves both FOR SHARE holders coexist without blocking each other.
          await readersBarrier.arrive();
          readersLockedCount += 1;
          if (readersLockedCount === 2) resolveBothReadersLocked();
          await readersGate;
          return res;
        },
      );

    const reader1 = startReader("share_reader_1");
    const reader2 = startReader("share_reader_2");
    await bothReadersLocked;

    const writer = withScope(
      web,
      scope,
      { operation: "share_writer", isolation: "READ COMMITTED", maxRetries: 0 },
      async (tx) => {
        writerPid = await getBackendPid(tx.conn);
        resolveWriterPid();
        return await acquireLocks(
          tx,
          [
            {
              kind: "rows",
              table: "wallets",
              keys: [{ id: WALLET_A }],
              keyCodecs: { id: codecs.uuid },
              strength: "FOR NO KEY UPDATE",
            },
          ],
          WALLET_OVERLAY,
        );
      },
    );

    await writerReady;
    const blockers = await waitUntilBlockedBy({
      observer: migrator,
      blockedPid: writerPid,
      expectedBlockerPid: readerPids,
      racingPromise: writer,
    });
    expect(blockers.some((pid) => readerPids.includes(pid))).toBe(true);

    const locks = await inspectActiveLocks(migrator, [...readerPids, writerPid]);
    for (const rpid of readerPids) {
      expect(
        locks.some(
          (l) =>
            l.pid === rpid && l.relation === "wallets" && l.mode === "RowShareLock" && l.granted,
        ),
      ).toBe(true);
    }
    expect(locks.some((l) => l.pid === writerPid && !l.granted)).toBe(true);

    releaseReaders();
    const [rr1, rr2, wr] = await Promise.all([reader1, reader2, writer]);
    expect(rr1.status).toBe("applied");
    expect(rr2.status).toBe("applied");
    expect(wr.status).toBe("applied");
  });
});
