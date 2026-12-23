/**
 * Core invariant: The shared definition of the wire-fault campaign (see
 * `wire-faults-direct.test.ts`): for one route, every lane is swept and PostgreSQL's
 * committed state must agree with every reported outcome, every plan must hit the frame
 * it was recorded against, and each lane must reach the outcomes its rules exist for.
 */

import { appendFileSync } from "node:fs";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";
import { findPgBouncerBinary } from "../../src/testing/index.js";
import { formatReport, type SweepOptions, sweepLane } from "./campaign.js";
import { createWireEnv, describeReported, type WireEnv, type WireRoute } from "./harness.js";
import { ALL_LANES } from "./lanes.js";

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
    ...(process.env["PGCANON_WIRE_MAX_FAILURES"] !== undefined
      ? { maxFailures: Number.parseInt(process.env["PGCANON_WIRE_MAX_FAILURES"], 10) }
      : {}),
    resetMode: FULL,
    retryPhase: true,
    kills: route !== "bouncer-client",
    serverTimeouts: route === "direct",
    stalls: FULL ? "all" : "commit",
    splits: true,
  };
}

/**
 * Defines the campaign for one route. Each route lives in its own test file so the three
 * run in parallel. `PGCANON_WIRE_ROUTES` / `PGCANON_WIRE_LANES` narrow a run; a route a
 * filter asks for explicitly fails, rather than passing skipped, when PgBouncer is missing.
 */
export function defineWireFaultSuite(route: WireRoute): void {
  const requested = ROUTE_FILTER === undefined || ROUTE_FILTER.split(",").includes(route);
  const needsBouncer = route !== "direct";
  const hasBouncer = findPgBouncerBinary() !== undefined;
  if (needsBouncer && !hasBouncer && ROUTE_FILTER !== undefined && requested) {
    throw new Error(
      `PGCANON_WIRE_ROUTES=${ROUTE_FILTER} asks for ${route}, but no pgbouncer binary was found`,
    );
  }
  describe.skipIf(!requested || (needsBouncer && !hasBouncer))(`wire faults: ${route}`, () => {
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
        expect(report.coverageGaps, text).toEqual([]);
        expect(report.boundaries.frontend).toBeGreaterThan(0);
        expect(report.boundaries.backend).toBeGreaterThan(0);
      }, 3_600_000);
    }
  });
}
