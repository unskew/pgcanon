# `@pgcanon/core`

Shared leaf package for the `pgcanon` PostgreSQL 18+ toolkit (`@pgcanon/tx`, `@pgcanon/verify`, and `@pgcanon/pgtest`).

Requires **PostgreSQL 18+**, **Node.js `>=22.12.0`**, and **TypeScript `>=5.4`** (with `pg` `>=8.13.0 <9` as a peer dependency; ESM-native, loadable from CommonJS on Node `>=22.12` via `require(esm)` or dynamic `import()`).

## Install

```bash
pnpm add @pgcanon/core pg
```

## What It Owns

- **Driver Port:** `createPgDriver` (supports `onError` pool-error listener), `fromPgPool`, zero-cast `asPgClient` (`pg.PoolClient` promise-based query facade).
  - Managed `pgcanon` queries (`conn.query`, `conn.pipeline`, `driver.query`) apply per-query raw-text `types` overrides (never mutating global `pg.types.setTypeParser`) and preserve PostgreSQL Simple Query protocol when `params === undefined`.
  - Caller-facing `tx.pgClient.query(...)` / `conn.queryRaw(...)` preserve standard `pg` type parsers (real JS `boolean`, `number`, parsed `jsonb`) while rejecting callback-style calls, streams, and manual `connect`/`release`/`end`.
- **Single-Owner Brands & Overlay:** Module-private `WeakSet` scope and codec brands (`asTenant`, `asUser`, `asWorker`, `asSystem`, `asActor`, `asGuest`, `asShareToken` — with eager UUID and token-whitespace validation — plus `defineCodec`) and `defineOverlay` (`SemanticOverlay`, pure and zero-I/O so runtime services never need `@pgcanon/verify`).
- **Canonical Wire Codecs:** `codecs` (`uuid`, `text`, `integer`, `smallint`, `bigint`, `doublePrecision`, `boolean`, `timestamptz` / `PgInstant`, `date`, `bytea`, `interval`, `numeric` / `PgNumeric`, `jsonb`, `array`, `textEnum`, `pgEnum`, `jsonArray`, `countNumber`, `sumNumeric`), `outputShape`, `nullableField`, `canonicalJsonStringify`.
  - **JSONB precision note:** `codecs.jsonb` decodes via JavaScript `JSON.parse`, so IEEE-754 numbers outside `Number.MIN_SAFE_INTEGER..Number.MAX_SAFE_INTEGER` ($\pm 2^{53} - 1$) lose precision inside arbitrary JSON objects. Store precision-sensitive large integers or decimals as strings inside `jsonb`, or use top-level `codecs.bigint` / `codecs.numeric` / `codecs.jsonArray(codecs.bigint)`.
  - **PostgreSQL array domain note:** `codecs.array` (and built-in array codecs such as `codecs.textArray`) models standard 1-based, 1-dimensional dense PostgreSQL arrays (`array_ndims = 1`, `array_lower = 1`); multi-dimensional arrays (`PGCANON_MULTIDIM_ARRAY`) and non-empty arrays with non-default lower bounds such as `'[0:1]={a,b}'` (`PGCANON_NON_DEFAULT_ARRAY_BOUNDS`) fail closed rather than silently losing dimensionality or subscript information.
- **Migration Execution & Error Utilities:** `executeSqlMigrationStep` (single-pass migration execution with `"auto"` / `"transactional"` / `"statement-by-statement"` modes, zero double-execution replay, `PGCANON_MIGRATION_PARTIALLY_APPLIED` partial-commit diagnostics, `PGCANON_MIGRATION_UNCOMMITTED_TX` idle verification, and dedicated connection disposal), error classifiers (`PgCanonInvariantError`, `PgCanonCommitUnknownError`, `isPgCanonCommitUnknownError`, `isCommitOutcomeUnknownError`, `isConnectionLossError`, `isPgDatabaseError`), and shared types. (Unstable cross-package SQL-lexer, identifier, URL, and contract plumbing lives under `@pgcanon/core/internal`.)

## Minimal Example

```ts
import { codecs, createPgDriver, outputShape } from "@pgcanon/core";

const shape = outputShape({
  id: codecs.uuid,
  totalMinor: codecs.bigint,
  createdAt: codecs.timestamptz,
});

const driver = createPgDriver({ connectionString: process.env["DATABASE_URL"], max: 4 });
try {
  const res = await driver.query<{ readonly now_utc: string }>(
    "SELECT pg_catalog.to_char(pg_catalog.now() AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS now_utc",
  );
  const wire = shape.toWire({
    id: "01950000-0000-7000-8000-000000000001",
    totalMinor: 9007199254740993n,
    createdAt: codecs.timestamptz.decode(res.rows[0]?.now_utc ?? ""),
  });
  console.log(shape.fromWire(wire));
} finally {
  await driver.close();
}
```
