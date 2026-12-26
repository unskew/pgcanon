/**
 * Core invariant: The shared definition of the wire-fault campaign (see
 * `wire-faults-direct-a.test.ts` / `wire-faults-direct-b.test.ts`): for one route
 * (or lane-group shard), every assigned lane is swept and PostgreSQL's committed state
 * must agree with every reported outcome, every plan must hit the frame it was recorded
 * against, and each lane must reach the outcomes its rules exist for.
 */

import { appendFileSync } from "node:fs";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";
import { findPgBouncerBinary } from "../../src/testing/index.js";
import { formatReport, type SweepOptions, sweepLane } from "./campaign.js";
import {
  createWireEnv,
  describeReported,
  type Lane,
  type WireEnv,
  type WireRoute,
} from "./harness.js";
import {
  ALL_LANES,
  coalescingClaimLane,
  coalescingLaneBumped,
  coalescingLaneClean,
  coalescingReclaimLane,
  coalescingStaleCompleteLane,
  keyedLaneFinal,
  keyedLaneSystem,
  keyedLaneTenant,
  migrationBlockScriptLane,
  migrationScriptLane,
  migrationSplitLane,
  ormWrappedLane,
  plainFinalLane,
  plainLane,
  previewLane,
  queueClaimLane,
  queueCompleteLane,
  queueInTxLane,
  queueInTxStaleLane,
  queueReclaimLane,
  queueStaleCompleteLane,
  rejectLane,
  savepointLane,
  serializableLane,
  sideConnectionLane,
  systemLane,
} from "./lanes.js";

export interface WireFaultLaneGroup {
  readonly id: string;
  readonly lanes: readonly Lane[];
}

/**
 * Duration-balanced disjoint partition of the 26 wire-fault lanes (4 `stallEverySync`
 * lanes, 1–2 keyed retry-heavy lanes, 3 job queue lanes, 2–3 coalescing lanes, and
 * paired `withScope`/migration lanes per shard).
 */
const SHARD_GROUP_A: readonly Lane[] = [
  plainLane,
  savepointLane,
  queueClaimLane,
  migrationScriptLane,
  keyedLaneSystem,
  sideConnectionLane,
  serializableLane,
  rejectLane,
  queueReclaimLane,
  queueInTxLane,
  coalescingLaneClean,
  coalescingClaimLane,
  coalescingStaleCompleteLane,
];

const SHARD_GROUP_B: readonly Lane[] = [
  keyedLaneTenant,
  queueCompleteLane,
  migrationSplitLane,
  migrationBlockScriptLane,
  keyedLaneFinal,
  ormWrappedLane,
  systemLane,
  plainFinalLane,
  previewLane,
  queueStaleCompleteLane,
  queueInTxStaleLane,
  coalescingLaneBumped,
  coalescingReclaimLane,
];

export const WIRE_FAULT_ROUTE_SHARDS = {
  direct: [
    { id: "a", lanes: SHARD_GROUP_A },
    { id: "b", lanes: SHARD_GROUP_B },
  ],
  "bouncer-server": [
    { id: "a", lanes: SHARD_GROUP_A },
    { id: "b", lanes: SHARD_GROUP_B },
  ],
  "bouncer-client": [{ id: "all", lanes: ALL_LANES }],
} as const satisfies Readonly<Record<WireRoute, readonly WireFaultLaneGroup[]>>;

const FULL = process.env["PGCANON_WIRE_SWEEP"] === "full";
const LANE_FILTER = process.env["PGCANON_WIRE_LANES"];
const ROUTE_FILTER = process.env["PGCANON_WIRE_ROUTES"];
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
 * Defines the campaign for one route (or one isolated lane-group shard of a route).
 * Each shard lives in its own test file with its own cloned DB, wire proxy, and
 * PgBouncer instance (when applicable) so shards run safely in parallel.
 * `PGCANON_WIRE_ROUTES` / `PGCANON_WIRE_LANES` narrow a run; empty filtered shards
 * skip cleanly, while a route a filter asks for explicitly fails loudly when
 * PgBouncer is missing.
 */
export function defineWireFaultSuite(route: WireRoute, group?: WireFaultLaneGroup): void {
  const requested = ROUTE_FILTER === undefined || ROUTE_FILTER.split(",").includes(route);
  const needsBouncer = route !== "direct";
  const hasBouncer = findPgBouncerBinary() !== undefined;
  if (needsBouncer && !hasBouncer && ROUTE_FILTER !== undefined && requested) {
    throw new Error(
      `PGCANON_WIRE_ROUTES=${ROUTE_FILTER} asks for ${route}, but no pgbouncer binary was found`,
    );
  }
  const allowedLanes = LANE_FILTER === undefined ? undefined : LANE_FILTER.split(",");
  const groupLanes = (group?.lanes ?? ALL_LANES).filter(
    (l) => allowedLanes === undefined || allowedLanes.includes(l.name),
  );
  const suiteName = group === undefined ? route : `${route}-${group.id}`;
  const cloneName = `pgc_wire_${route.replace("-", "_")}${group === undefined ? "" : `_${group.id}`}_${process.pid}`;
  describe.skipIf(!requested || (needsBouncer && !hasBouncer) || groupLanes.length === 0)(
    `wire faults: ${suiteName}`,
    () => {
      let env: WireEnv;

      beforeAll(async () => {
        const cfg = inject("pgTestConfig");
        env = await createWireEnv({
          adminUrl: cfg.adminUrl,
          templateName: cfg.templateName,
          route,
          cloneName,
        });
      }, 120_000);

      afterAll(async () => {
        await env?.close();
      }, 120_000);

      for (const lane of groupLanes) {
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
    },
  );
}
