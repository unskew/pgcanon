import { defineConfig } from "vitest/config";

/**
 * Explicit manifest classifying EVERY `*.test.ts` file matched by `vitest.config.ts`.
 * `packages/kernel/test/compat-manifest.test.ts` enforces that every test file on disk
 * appears in exactly one bucket (`pristine`, `suite`, or `excluded`), with zero stale
 * entries, zero duplicates, and a non-empty reason for every excluded file.
 *
 * Moving or adding a test file without updating this manifest fails CI immediately so
 * PostgreSQL 15/16/17/19 coverage can never silently drop by filename.
 */
export const COMPAT_TEST_MANIFEST = {
  /**
   * Cluster-wide role/settings tests that run first on an untouched server,
   * one file at a time (`PGCANON_TEST_PRISTINE=1 VITEST_MAX_WORKERS=1`).
   */
  pristine: [
    "packages/kernel/test/audit-suggestions.test.ts",
    "packages/kernel/test/azure-managed-bootstrap.test.ts",
    "packages/kernel/test/existing-database-bootstrap.test.ts",
    "packages/kernel/test/managed-admin-bootstrap.test.ts",
    "packages/kernel/test/non-superuser-cleanup.test.ts",
  ],
  /**
   * Published-package suites (plus the manifest guard itself) that run on every
   * supported PostgreSQL major via `pnpm test:compat` (15, 16, 17, 19; `pnpm test`
   * covers 18). Tests whose fixtures plant newer features skip themselves.
   */
  suite: [
    "examples/drizzle-starter/test/drizzle-starter.test.ts",
    "examples/kysely-sqlc/test/kysely-and-sqlc.test.ts",
    "packages/core/test/conn-url.test.ts",
    "packages/core/test/scope-id.test.ts",
    "packages/kernel/test/compat-manifest.test.ts",
    "packages/kernel/test/graph-free-queues.test.ts",
    "packages/kernel/test/overlay-locks.test.ts",
    "packages/kernel/test/p0-polish-audit-regressions.test.ts",
    "packages/kernel/test/p0-r10-audit-regressions.test.ts",
    "packages/kernel/test/p0-r11-audit-regressions.test.ts",
    "packages/kernel/test/p0-r12-audit-regressions.test.ts",
    "packages/kernel/test/p0-r13-audit-regressions.test.ts",
    "packages/kernel/test/p0-r14-audit-regressions.test.ts",
    "packages/kernel/test/p0-r15-audit-regressions.test.ts",
    "packages/kernel/test/p0-r16-audit-regressions.test.ts",
    "packages/kernel/test/p0-r17-audit-regressions.test.ts",
    "packages/kernel/test/p0-r18-audit-regressions.test.ts",
    "packages/kernel/test/p0-r19-audit-regressions.test.ts",
    "packages/kernel/test/p0-r2-audit-regressions.test.ts",
    "packages/kernel/test/p0-r20-audit-regressions.test.ts",
    "packages/kernel/test/p0-r21-audit-regressions.test.ts",
    "packages/kernel/test/p0-r22-audit-regressions.test.ts",
    "packages/kernel/test/p0-r23-audit-regressions.test.ts",
    "packages/kernel/test/p0-r24-audit-regressions.test.ts",
    "packages/kernel/test/p0-r25-audit-regressions.test.ts",
    "packages/kernel/test/p0-r26-audit-regressions.test.ts",
    "packages/kernel/test/p0-r27-dx-and-regressions.test.ts",
    "packages/kernel/test/p0-r3-audit-regressions.test.ts",
    "packages/kernel/test/p0-r4-audit-regressions.test.ts",
    "packages/kernel/test/p0-r5-audit-regressions.test.ts",
    "packages/kernel/test/p0-r6-audit-regressions.test.ts",
    "packages/kernel/test/p0-r7-audit-regressions.test.ts",
    "packages/kernel/test/p0-r8-audit-regressions.test.ts",
    "packages/kernel/test/p0-r9-audit-regressions.test.ts",
    "packages/kernel/test/p0-wave1-dx-redesign.test.ts",
    "packages/kernel/test/p0-wave2-refactors-and-fixes.test.ts",
    "packages/kernel/test/p1-adoption-and-profiles.test.ts",
    "packages/kernel/test/pg-compat.test.ts",
    "packages/verify/test/audit-dogfood.test.ts",
    "packages/verify/test/audit.test.ts",
    "packages/verify/test/diff-roles.test.ts",
    "packages/verify/test/dotted-names.test.ts",
  ],
  /**
   * Every test file intentionally outside `pnpm test:compat`, with a concise reason.
   */
  excluded: {
    "examples/anti-todo/test/catalog-security.test.ts":
      "Private @pgcanon/kernel Anti-Todo example (PG 18+ only)",
    "examples/anti-todo/test/concurrency-0a.test.ts":
      "Private @pgcanon/kernel Anti-Todo example (PG 18+ only)",
    "examples/anti-todo/test/concurrency-0b.test.ts":
      "Private @pgcanon/kernel Anti-Todo example (PG 18+ only)",
    "examples/anti-todo/test/explain-and-pgbouncer-0b.test.ts":
      "Private @pgcanon/kernel Anti-Todo example (PG 18+ only)",
    "examples/anti-todo/test/golden-sql-snapshots.test.ts":
      "Private @pgcanon/kernel Anti-Todo example (PG 18+ only)",
    "examples/anti-todo/test/iteration-4-ergonomics.test.ts":
      "Private @pgcanon/kernel Anti-Todo example (PG 18+ only)",
    "examples/anti-todo/test/projections-r1-r5.test.ts":
      "Private @pgcanon/kernel Anti-Todo example (PG 18+ only)",
    "examples/anti-todo/test/pure-decide-and-codecs.test.ts":
      "Private @pgcanon/kernel Anti-Todo example (PG 18+ only)",
    "examples/anti-todo/test/scenarios-0a.test.ts":
      "Private @pgcanon/kernel Anti-Todo example (PG 18+ only)",
    "examples/anti-todo/test/scenarios-0b.test.ts":
      "Private @pgcanon/kernel Anti-Todo example (PG 18+ only)",
    "examples/anti-todo/test/transitions-w0-w6.test.ts":
      "Private @pgcanon/kernel Anti-Todo example (PG 18+ only)",
    "examples/anti-todo/test/verify-schema-and-guards.test.ts":
      "Private @pgcanon/kernel Anti-Todo example (PG 18+ only)",
    "packages/kernel/test/architecture-boundaries.test.ts":
      "Static filesystem ADR boundary check (no database; covered by pnpm test)",
    "packages/kernel/test/canary-findings.test.ts":
      "Private @pgcanon/kernel Graph/Projection/Transition suite (PG 18+ template)",
    "packages/kernel/test/cli-and-managed-bootstrap.test.ts":
      "Private @pgcanon/kernel pgcanon-kernel CLI & Graph suite (PG 18+ template)",
    "packages/kernel/test/combinators-and-diagnostics.test.ts":
      "Private @pgcanon/kernel pure Graph/combinators unit suite (covered by pnpm test)",
    "packages/kernel/test/consumer-tsconfig.test.ts":
      "Builds dist/, packs tarballs, and typechecks consumer fixtures (covered by pnpm test)",
    "packages/kernel/test/graph-and-scopes.test.ts":
      "Private @pgcanon/kernel pure Graph/scope unit suite (covered by pnpm test)",
    "packages/kernel/test/p0-execution-contract.test.ts":
      "Private @pgcanon/kernel compiler/exec contract suite (PG 18+ template)",
    "packages/kernel/test/p0-publish-hardening.test.ts":
      "Mocks server_version_num 180007 against live cfg.adminUrl (fails major check on PG 15/16/17/19)",
    "packages/kernel/test/p0-wave3-final-prepublish.test.ts":
      "Boots local withPgCluster and mutates PGCANON_TEST_ADMIN_URL / PGCANON_PG_BIN (covered by pnpm test)",
    "packages/kernel/test/pgtest-locale.test.ts":
      "Tests local pg_ctl boot with unset locale env; self-skips when PGCANON_TEST_ADMIN_URL is set",
    "packages/kernel/test/projection-compiler.test.ts":
      "Private @pgcanon/kernel pure Projection compiler unit suite (covered by pnpm test)",
    "packages/kernel/test/projection-expr-extensions.test.ts":
      "Private @pgcanon/kernel Graph/Projection suite (PG 18+ template)",
    "packages/kernel/test/reference-verify-and-overlay.test.ts":
      "Private @pgcanon/kernel CLI & Anti-Todo migration suite (PG 18+ template)",
    "packages/kernel/test/second-domain-world.test.ts":
      "Private @pgcanon/kernel Graph/Projection/Transition suite (PG 18+ only)",
    "packages/kernel/test/security-db4-regressions.test.ts":
      "Imports private wire-faults harness helpers (hostPortOf/terminateBackend); covered by pnpm test (PG 18+)",
    "packages/kernel/test/transition-builder.test.ts":
      "Private @pgcanon/kernel Transition builder suite (PG 18+ template)",
    "packages/kernel/test/transition-compiler.test.ts":
      "Private @pgcanon/kernel pure Transition compiler unit suite (covered by pnpm test)",
    "packages/kernel/test/tx-nesting.test.ts":
      "Uses private kernel Anti-Todo template tables (export_batches/jobs) and PG 18 uuidv7()",
    "packages/kernel/test/type-bench-200.test.ts":
      "TypeScript Graph instantiation benchmark (no database; covered by pnpm test)",
    "packages/kernel/test/unanswered-statement.test.ts":
      "Uses wire-faults harness requiring private kernel Anti-Todo template (tenants_last_owner)",
    "packages/kernel/test/wire-faults-bouncer-client.test.ts":
      "Wire-fault campaign requiring private kernel Anti-Todo template (PG 18+)",
    "packages/kernel/test/wire-faults-bouncer-server-a.test.ts":
      "Wire-fault campaign shard A requiring private kernel Anti-Todo template (PG 18+)",
    "packages/kernel/test/wire-faults-bouncer-server-b.test.ts":
      "Wire-fault campaign shard B requiring private kernel Anti-Todo template (PG 18+)",
    "packages/kernel/test/wire-faults-direct-a.test.ts":
      "Wire-fault campaign shard A requiring private kernel Anti-Todo template (PG 18+)",
    "packages/kernel/test/wire-faults-direct-b.test.ts":
      "Wire-fault campaign shard B requiring private kernel Anti-Todo template (PG 18+)",
    "packages/kernel/test/wire-faults-judge.test.ts":
      "Wire-fault judge requiring private kernel Anti-Todo template (PG 18+)",
    "packages/kernel/test/wire-proxy.test.ts":
      "Pure Node TCP wire-proxy framing test (no database; covered by pnpm test)",
    "packages/kernel/test/with-scope-interop.test.ts":
      "Uses private kernel Anti-Todo template tables (users/tenants/tenants_last_owner)",
    "rosetta/drizzle-triggers/test/with-scope-drizzle.test.ts":
      "Private @pgcanon/kernel + Anti-Todo Rosetta suite (PG 18+ only)",
    "rosetta/suite/test/rosetta-3tier.test.ts":
      "Private @pgcanon/kernel + Anti-Todo Rosetta 3-tier suite (PG 18+ only)",
  },
} as const satisfies {
  readonly pristine: readonly string[];
  readonly suite: readonly string[];
  readonly excluded: Readonly<Record<string, string>>;
};

export function resolveCompatConfig(env: NodeJS.ProcessEnv = process.env): {
  readonly pristine: boolean;
  readonly include: string[];
  readonly globalSetup: string[];
} {
  const pristine = env["PGCANON_TEST_PRISTINE"] === "1";
  return {
    pristine,
    include: pristine ? [...COMPAT_TEST_MANIFEST.pristine] : [...COMPAT_TEST_MANIFEST.suite],
    globalSetup: pristine ? [] : ["packages/kernel/test/compat-global-setup.ts"],
  };
}

const resolved = resolveCompatConfig(process.env);

export default defineConfig({
  resolve: {
    conditions: ["pgcanon-source", "import", "module", "node", "default"],
  },
  test: {
    environment: "node",
    include: resolved.include,
    exclude: ["**/node_modules/**"],
    globalSetup: resolved.globalSetup,
    testTimeout: 60_000,
    hookTimeout: 60_000,
    pool: "forks",
  },
});
