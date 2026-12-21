# Kysely & `sqlc-gen-ts` Recipes (`@pgcanon/tx` + `@pgcanon/verify`)

Live-tested integration recipes showing how to wrap **Kysely** and **`sqlc-gen-ts`** (`pg` driver) inside `@pgcanon/tx` (`withScope` / `createTxRunner`) with zero ORM dependencies in `@pgcanon/tx`, paired with `emitOverlayPolicyStubs` (`pgcanon stubs`).

- [`src/kysely-adapter.ts`](src/kysely-adapter.ts) — ~35-line copy-paste Kysely `Driver` / `DatabaseConnection` wrapping `tx.pgClient` and blocking nested `db.transaction()` (use `tx.savepoint(...)` for a step that may fail).
- [`src/sqlc-queries.ts`](src/sqlc-queries.ts) — `sqlc-gen-ts` (`rowMode: "array"`) generated query interface accepting `tx.pgClient` directly with zero casts.
- [`test/kysely-and-sqlc.test.ts`](test/kysely-and-sqlc.test.ts) — live PostgreSQL 18.7 proof covering Kysely, `sqlc-gen-ts`, `emitOverlayPolicyStubs` + `pgcanon stubs`, `createTxRunner`, typed `acquireLocks` / `claimQueueBatch` (`nullableField` soundness), and generic `asShareToken` (`shareResourceId`).
