/**
 * Core invariant: Proves on real PostgreSQL 18 that `@pgcanon/tx` reports
 * transaction outcomes truthfully when a real connection fails at any protocol
 * message boundary: `withScope` (plain, savepoint, preview, serializable,
 * reject, system, keyed) and the queue (claim, complete, stale lease, reclaim,
 * in-transaction completion, coalescing) are cut before and after every frame
 * in both directions — directly, in front of PgBouncer, and between PgBouncer
 * and PostgreSQL — plus server-side kills, server timeouts, black holes and
 * split frames. PostgreSQL's committed state is the judge (see
 * `wire-faults/lanes.ts` for the rules). `PGCANON_WIRE_SWEEP=full` also cuts
 * with RST and black-holes every `Sync`/`Query`.
 */

import { appendFileSync } from "node:fs";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";
import { findPgBouncerBinary } from "../src/testing/index.js";
import { formatReport, type SweepOptions, sweepLane } from "./wire-faults/campaign.js";
import {
  createWireEnv,
  describeReported,
  type WireEnv,
  type WireRoute,
} from "./wire-faults/harness.js";
import { ALL_LANES } from "./wire-faults/lanes.js";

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

const FULL = process.env["PGCANON_WIRE_SWEEP"] === "full";
const LANE_FILTER = process.env["PGCANON_WIRE_LANES"];
const ROUTE_FILTER = process.env["PGCANON_WIRE_ROUTES"];
const hasBouncer = findPgBouncerBinary() !== undefined;

const routes: readonly WireRoute[] = (
  ["direct", "bouncer-client", "bouncer-server"] as const
).filter((r) => ROUTE_FILTER === undefined || ROUTE_FILTER.split(",").includes(r));
const lanes = ALL_LANES.filter(
  (l) => LANE_FILTER === undefined || LANE_FILTER.split(",").includes(l.name),
);

const TRACE = process.env["PGCANON_WIRE_TRACE"];

function optionsFor(route: WireRoute): SweepOptions {
  return {
    ...(TRACE !== undefined
      ? {
          onTrial: (r) =>
            appendFileSync(
              TRACE,
              `[${route}] ${r.lane} :: ${r.label} => ${describeReported(r.reported)} fired=${r.firedFaults}${r.violations.length > 0 ? ` VIOLATIONS=${JSON.stringify(r.violations)}` : ""}\n`,
            ),
        }
      : {}),
    resetMode: FULL,
    retryPhase: true,
    kills: route !== "bouncer-client",
    serverTimeouts: route === "direct",
    stalls: FULL ? "all" : "commit",
    splits: true,
  };
}

for (const route of routes) {
  describe.skipIf(route !== "direct" && !hasBouncer)(`wire faults: ${route}`, () => {
    let env: WireEnv;

    beforeAll(async () => {
      const cfg = inject("pgTestConfig");
      env = await createWireEnv({
        adminUrl: cfg.adminUrl,
        templateName: cfg.templateName,
        route,
        cloneName: `pgc_wire_${route.replace("-", "_")}_${process.pid}`,
      });
    }, 120_000);

    afterAll(async () => {
      await env?.close();
    }, 120_000);

    for (const lane of lanes) {
      it(`${lane.name}: PostgreSQL agrees with every reported outcome`, async () => {
        const report = await sweepLane(env, lane, optionsFor(route));
        const text = formatReport(report);
        const reportFile = process.env["PGCANON_WIRE_REPORT"];
        if (reportFile !== undefined) appendFileSync(reportFile, `[${route}] ${text}\n`);
        expect(report.failures.length, text).toBe(0);
        expect(report.unfired, text).toEqual([]);
        expect(report.boundaries.frontend).toBeGreaterThan(0);
        expect(report.boundaries.backend).toBeGreaterThan(0);
      }, 3_600_000);
    }
  });
}
