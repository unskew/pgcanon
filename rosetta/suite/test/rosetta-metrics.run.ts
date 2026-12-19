import { it } from "vitest";
import { collectRosettaMetrics } from "../src/benchmark-metrics.js";

it("collects empirical Rosetta round-trip and tsc metrics", async () => {
  const report = await collectRosettaMetrics();
  console.log(JSON.stringify(report, null, 2));
}, 120_000);
