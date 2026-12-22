import { defineConfig } from "vitest/config";

export default defineConfig({
  resolve: {
    conditions: ["pgcanon-source", "import", "module", "node", "default"],
  },
  test: {
    environment: "node",
    // Some tests run `pg_ctl` directly, which macOS aborts when no locale is set.
    env: { LC_ALL: "C" },
    include: [
      "packages/*/test/**/*.test.ts",
      "examples/*/test/**/*.test.ts",
      "rosetta/*/test/**/*.test.ts",
    ],
    globalSetup: ["examples/anti-todo/test/global-setup.ts"],
    testTimeout: 30_000,
    hookTimeout: 30_000,
    pool: "forks",
  },
});
