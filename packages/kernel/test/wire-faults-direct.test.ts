/**
 * Core invariant: Proves on real PostgreSQL 18 that `@pgcanon/tx` reports
 * transaction outcomes truthfully when a real connection fails at any protocol
 * message boundary: `withScope` (plain, final-attempt, side connection, savepoint,
 * preview, serializable, reject, system, keyed) and the queue (claim, complete,
 * stale lease, reclaim, in-transaction completion, coalescing with one and two
 * workers) are cut before and after every frame of every connection in both
 * directions, connecting straight to PostgreSQL, plus server-side kills, server
 * timeouts (`idle_in_transaction_session_timeout`, `transaction_timeout`), black holes
 * and split frames. PostgreSQL's committed state is the judge (rules in
 * `wire-faults/lanes.ts`). `PGCANON_WIRE_SWEEP=full` also cuts with RST and black-holes
 * every `Sync`/`Query`; `PGCANON_WIRE_LANES` narrows the lanes.
 */

import { defineWireFaultSuite } from "./wire-faults/suite.js";

defineWireFaultSuite("direct");
