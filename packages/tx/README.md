# `@pgcanon/tx`

Lean, Graph-free PostgreSQL 18+ custody and transaction execution envelope. Depends only on `@pgcanon/core` and `pg` — zero imports of `@pgcanon/kernel`, `Graph`, `Projection`, or `expr` AST.

- **`withScope`** — operation-owned `BEGIN ... COMMIT` with `WeakSet`-branded scopes, pre-committed system audit custody, blocked manual tx/role control, leak/unawaited-query guards, optional keyed idempotency receipts, and `CommitUnknown` preservation.
- **`acquireLocks` / `planOverlayLockOrder` / `compileOverlayLock`** — advisory-before-row lock planning across `SemanticOverlay` lock-order DAGs with `COLLATE "C"` solely on text/varchar keys.
- **`defineQueue` / `queueFromOverlay` / `claimQueueBatch` / `completeQueueItem` / `completeCoalescingItem`** — `FOR NO KEY UPDATE SKIP LOCKED` lease claiming with `attempts` fencing and coalescing `revColumn` CAS completion.

```ts
import {
  acquireLocks,
  asTenant,
  claimQueueBatch,
  codecs,
  completeQueueItem,
  createPgDriver,
  defineQueue,
  queueFromOverlay,
  withScope,
} from "@pgcanon/tx";
import { drizzle } from "drizzle-orm/node-postgres";

const driver = createPgDriver(pool);
const outbox = defineQueue({
  table: "outbox",
  primaryKey: ["tenant_id", "id"],
  columns: { tenant_id: codecs.uuid, id: codecs.uuid, attempts: codecs.integer },
});
// Or derive from a SemanticOverlay:
const overlayOutbox = queueFromOverlay(overlay, "outbox", {
  primaryKey: ["tenant_id", "id"],
  columns: { tenant_id: codecs.uuid, id: codecs.uuid, attempts: codecs.integer },
});

await withScope(
  driver,
  asTenant(tenantId, userId),
  { operation: "wallet.transfer" },
  async (tx) => {
    await acquireLocks(
      tx,
      [
        {
          kind: "rows",
          table: "wallets",
          keys: [{ id: fromId }, { id: toId }],
          keyCodecs: { id: codecs.uuid },
        },
      ],
      overlay,
    );
    const db = drizzle(tx.pgClient, { schema }); // zero-cast pg.ClientBase adapter
    // ...queries run inside the guarded scoped transaction...
  },
);

const { items } = await claimQueueBatch(driver, outbox, { scope, limit: 10, leaseSeconds: 30 });
for (const item of items) {
  await completeQueueItem(driver, overlayOutbox, {
    scope,
    key: { tenant_id: item.tenant_id, id: item.id },
    outcome: "delivered",
    expectedAttempts: item.attempts as number,
  });
}
```
