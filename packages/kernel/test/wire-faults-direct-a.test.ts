/**
 * Core invariant: Shard `a` of the direct-route wire-fault campaign (13 of 26 lanes;
 * paired with `wire-faults-direct-b.test.ts` to cover 26/26 lanes with zero overlap).
 * Each shard owns an isolated cloned DB and wire proxy so shards run in parallel.
 */

import { defineWireFaultSuite, WIRE_FAULT_ROUTE_SHARDS } from "./wire-faults/suite.js";

defineWireFaultSuite("direct", WIRE_FAULT_ROUTE_SHARDS.direct[0]);
