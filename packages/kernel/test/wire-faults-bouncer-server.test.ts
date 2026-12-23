/**
 * Core invariant: Proves on real PostgreSQL 18 that `@pgcanon/tx` reports
 * transaction outcomes truthfully when a real connection fails at any protocol
 * message boundary: `withScope` (plain, final-attempt, side connection, savepoint,
 * preview, serializable, reject, system, keyed) and the queue (claim, complete,
 * stale lease, reclaim, in-transaction completion, coalescing with one and two
 * workers) are cut before and after every frame of every connection in both
 * directions, between a transaction-mode PgBouncer and PostgreSQL (every trial starts
 * with no pooled server link, so frame numbers are stable), plus server-side kills,
 * black holes and split frames. Same rules as `wire-faults-direct.test.ts`.
 */

import { defineWireFaultSuite } from "./wire-faults/suite.js";

defineWireFaultSuite("bouncer-server");
