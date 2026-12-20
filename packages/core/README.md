# `@pgcanon/core`

Shared leaf package for the `pgcanon` PostgreSQL 18+ toolkit (`@pgcanon/tx`, `@pgcanon/verify`, and `@pgcanon/pgtest`).

Requires **PostgreSQL 18+** and **Node.js `>=22.12.0`** (with `pg` `>=8.11.0 <9` as a peer dependency).

Owns the thin `PgDriver` port (`createPgDriver`, `fromPgPool`, zero-cast `asPgClient`), the single module-private `WeakSet` scope and codec brands (`asTenant`, `asUser`, `asSystem`, `asActor`, `asGuest`, `asShareToken`), lossless wire codecs (`PgInstant`, `bigint`, `PgNumeric`, `outputShape`), canonical JSON fingerprinting, SQL identifier/lexer helpers, error classifiers, and shared types.

- Managed `pgcanon` queries (`conn.query`, `conn.pipeline`, `driver.query`) apply per-query raw-text `types` overrides (never mutating global `pg.types.setTypeParser`) and preserve PostgreSQL Simple Query protocol when `params === undefined`.
- Caller-facing `tx.pgClient.query(...)` / `conn.queryRaw(...)` preserve standard `pg` type parsers (real JS `boolean`, `number`, parsed `jsonb`) while blocking manual lifecycle calls (`connect`/`release`/`end`).
