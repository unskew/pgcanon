import { defineConfig } from "vitest/config";

/**
 * Published-package suites that run on every supported PostgreSQL major
 * (`pnpm test:compat`). Tests whose fixtures plant newer features skip themselves.
 * Excluded: suites that use the PG 18-only private kernel, compare against a second
 * local cluster, or need a pristine cluster of their own.
 *
 * Files are chosen by name: a test moved out of a `p0-*` or `p1-*` file stops running on
 * PostgreSQL 15, 16, 17 and 19 unless its new file is listed here too.
 */
const PRISTINE_ONLY = [
  "packages/kernel/test/audit-suggestions.test.ts",
  "packages/kernel/test/existing-database-bootstrap.test.ts",
  "packages/kernel/test/managed-admin-bootstrap.test.ts",
  "packages/kernel/test/non-superuser-cleanup.test.ts",
];
const pristine = process.env["PGCANON_TEST_PRISTINE"] !== undefined;

export default defineConfig({
  resolve: {
    conditions: ["pgcanon-source", "import", "module", "node", "default"],
  },
  test: {
    environment: "node",
    include: pristine ? PRISTINE_ONLY : [
      "packages/kernel/test/pg-compat.test.ts",
      "examples/drizzle-starter/test/**/*.test.ts",
      "examples/kysely-sqlc/test/**/*.test.ts",
      "packages/kernel/test/graph-free-queues.test.ts",
      "packages/kernel/test/overlay-locks.test.ts",
      "packages/kernel/test/p0-*.test.ts",
      "packages/kernel/test/p1-*.test.ts",
      "packages/verify/test/*.test.ts",
    ],
    exclude: [
      "**/node_modules/**",
      "packages/kernel/test/p0-execution-contract.test.ts",
      "packages/kernel/test/p0-publish-hardening.test.ts",
      "packages/kernel/test/p0-wave3-final-prepublish.test.ts",
    ],
    globalSetup: pristine ? [] : ["packages/kernel/test/compat-global-setup.ts"],
    testTimeout: 60_000,
    hookTimeout: 60_000,
    pool: "forks",
  },
});
