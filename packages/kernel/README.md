# `@pgcanon/kernel`

Full-kernel umbrella package (PostgreSQL 18+) over the standalone PostgreSQL 15+ packages:

- `@pgcanon/core` — shared primitives (scopes with single module-private `WeakSet` brand, codecs, canonical JSON, driver port, SQL identifier/lexer helpers, shared types)
- `@pgcanon/tx` — Graph-free transaction custody envelope (`withScope`, `asPgClient`, overlay lock planner, lease-fenced queues, receipts)
- `@pgcanon/verify` — Graph-free Reference-DB Catalog Oracle, `SemanticOverlay`, bootstrap SQL, and the `pgcanon` CLI (`diff`, `bootstrap`)
- `@pgcanon/pgtest` — PostgreSQL 15+ `STRATEGY FILE_COPY` template cloning and deterministic 2-connection concurrency test harness

## Full-Kernel Surfaces Hosted Here

- **Declarative ontology & writers:** `Graph` (`defineGraph`, `defineTable`, `col`), `Transition` (`sqlTransition`, `lockedTransition`, `definerTransition`, `transition`), and `atomic`
- **Graph-mode verification & tooling:** `verifySchema`, `emitCatalogGuards`, `reconcileCounters`, `scaffoldGraph`, `introspectCatalog`, and the `pgcanon-kernel` CLI (`bootstrap`, `scaffold`, `verify`, `diff`, `guards`)
- **Frozen optional read companion:** `@pgcanon/kernel/projection` (`defineProjection`, `expr`, `run`, `runAll`, `explain`)

## Subpath Exports

- `@pgcanon/kernel` — full umbrella
- `@pgcanon/kernel/tx` — `@pgcanon/tx` plus `Transition`, `atomic`, and write-compiler helpers
- `@pgcanon/kernel/verify` — `@pgcanon/verify` plus `Graph`, `verifySchema`, `emitCatalogGuards`, `reconcileCounters`, `scaffoldGraph`, and `introspectCatalog`
- `@pgcanon/kernel/pgtest` / `@pgcanon/kernel/testing` — `@pgcanon/pgtest`
- `@pgcanon/kernel/projection` — frozen optional read-projection companion
- `@pgcanon/kernel/cli` — `pgcanon-kernel` CLI runner (`runCli`)
