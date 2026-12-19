import { defineConfig } from "vitest/config";

export default defineConfig({
  resolve: {
    conditions: ["pgcanon-source", "import", "module", "node", "default"],
  },
  test: {
    environment: "node",
    include: ["rosetta/suite/test/rosetta-metrics.run.ts"],
    testTimeout: 120_000,
    hookTimeout: 120_000,
  },
});
