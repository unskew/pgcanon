/**
 * Core invariant: Shard `a` of the PgBouncer-server-side wire-fault campaign (13 of 26
 * lanes; paired with `wire-faults-bouncer-server-b.test.ts` to cover 26/26 lanes with
 * zero overlap). Each shard owns an isolated cloned DB, wire proxy, and PgBouncer
 * instance so shards run in parallel.
 */

import { defineWireFaultSuite, WIRE_FAULT_ROUTE_SHARDS } from "./wire-faults/suite.js";

defineWireFaultSuite("bouncer-server", WIRE_FAULT_ROUTE_SHARDS["bouncer-server"][0]);
