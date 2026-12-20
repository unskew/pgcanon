# `@pgcanon/core`

Shared leaf package for the `pgcanon` PostgreSQL 18+ toolkit (`@pgcanon/tx`, `@pgcanon/verify`, `@pgcanon/pgtest`, and `@pgcanon/kernel`).

Owns the thin `PgDriver` port (`createPgDriver`, zero-cast `asPgClient`), the single module-private `WeakSet` scope brand (`asTenant`, `asUser`, `asSystem`, `asActor`, `asGuest`, `asShareToken`), lossless wire codecs (`PgInstant`, `bigint`, `PgNumeric`, `outputShape`), canonical JSON fingerprinting, SQL identifier/lexer helpers, and shared type-only definitions. Zero `Graph`, `Projection`, or `expr` AST code.
