# `@pgcanon/verify`

Standalone, Graph-free PostgreSQL 18+ verification and bootstrap toolkit depending only on `@pgcanon/core` and `pg`.

## APIs

- **Reference-DB Catalog Oracle:** `verifyAgainstReference`, `diffCatalogSnapshots`, `introspectCatalogRaw`, `loadSqlMigrationsFromDir`
- **Compact Semantic Overlay:** `defineOverlay`, `verifyOverlay` (zero I/O)
- **Bootstrap & Runtime Contract:** `emitKernelBootstrapSql`, `verifyKernelRuntimeContract`
- **Introspection primitives:** `runIntrospectionOnConn`, `introspectSchemaObjects`, `userSchemaPredicate`, `FALLBACK_TRACKED_ROLES`, `FALLBACK_RUNTIME_ROLES`, `qualifiedName`, `quoteIdent`, `parsePgBool`, `parsePgTextArray`, `mapPgPolicyCmd`

Pure modules (`catalog-diff.ts`, `catalog-types.ts`, `overlay.ts`) perform zero I/O and never import `pg`.

## CLI (`pgcanon`)

```sh
# Emit idempotent PG 18+ kernel bootstrap SQL
pgcanon bootstrap --out bootstrap.sql

# Diff a live PG 18+ DB against an already-migrated reference DB
pgcanon diff --url "$DATABASE_URL" --ref-url "$REF_DATABASE_URL" --overlay ./overlay.js --json

# Diff a live PG 18+ DB against ordered SQL migrations on a separate PG 18 cluster
pgcanon diff --url "$DATABASE_URL" --migrations ./migrations --admin-url "$PGCANON_ADMIN_URL"
```

Exit codes: `0` ok, `1` verification failed, `2` usage/config/runtime error. Legacy Graph-mode commands (`verify`, `guards`, `scaffold`) live in `pgcanon-kernel` (`@pgcanon/kernel`).
