/**
 * Core invariant: Pure, I/O-free whitelist codec registry (`PgCodec`) enforcing
 * lossless `bigint`, canonical microsecond `PgInstant` (`YYYY-MM-DDTHH:MM:SS.ffffffZ`),
 * finite `PgNumeric`, and explicit `$n::type` SQL casts across top-level and JSON outputs.
 */

import { assertCanonicalPgInstant, parsePgBigInt } from "./canonical-json.js";
import { PgCanonInvariantError } from "./errors.js";
import type { PgInstant } from "./types.js";

/** Finite decimal string representation (rejecting NaN / ±Infinity by default). */
export type PgNumeric = string;

export type PgCodecName =
  | "uuid"
  | "text"
  | "integer"
  | "smallint"
  | "bigint"
  | "boolean"
  | "timestamptz"
  | "numeric"
  | "jsonb"
  | "xid8"
  | "tsvector";

export interface PgCodec<TValue = unknown, TWire = unknown> {
  readonly name: PgCodecName;
  readonly pgType: string;
  /** SQL projection expression for a top-level column. */
  sqlExpr(colRef: string): string;
  /** SQL projection expression inside `json_build_object(...)`. */
  sqlJsonExpr(colRef: string): string;
  /** Decode raw PostgreSQL text-wire value into domain JS type. */
  decode(raw: string): TValue;
  /** Encode domain JS value into driver bind parameter (never `undefined`). */
  encode(value: TValue): string | number | boolean;
  /** Lossless JSON-safe HTTP / receipt wire encoding. */
  toWire(value: TValue): TWire;
  /** Restore exact domain JS type from wire encoding (e.g. `command_receipts` replay). */
  fromWire(wire: unknown): TValue;
}

const FINITE_NUMERIC_RE = /^-?(?:\d+(?:\.\d+)?|\.\d+)$/;

function assertFiniteNumeric(raw: string): PgNumeric {
  if (!FINITE_NUMERIC_RE.test(raw)) {
    throw new PgCanonInvariantError(
      "PGCANON_NON_FINITE_NUMERIC",
      `Non-finite or invalid numeric literal rejected by PgNumeric codec: ${JSON.stringify(raw)}`,
    );
  }
  return raw;
}

function parsePgInt32(raw: string, label: string): number {
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isSafeInteger(parsed) || String(parsed) !== raw.trim()) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_INTEGER",
      `Expected integer string for ${label}, got ${JSON.stringify(raw)}`,
    );
  }
  return parsed;
}

export const codecs = {
  uuid: {
    name: "uuid",
    pgType: "uuid",
    sqlExpr: (c) => `${c}::text`,
    sqlJsonExpr: (c) => `${c}::text`,
    decode: (raw) => raw,
    encode: (v) => v,
    toWire: (v) => v,
    fromWire: (w) => {
      if (typeof w !== "string") {
        throw new PgCanonInvariantError("PGCANON_WIRE_UUID", "Expected string UUID on wire");
      }
      return w;
    },
  } satisfies PgCodec<string, string>,

  text: {
    name: "text",
    pgType: "text",
    sqlExpr: (c) => c,
    sqlJsonExpr: (c) => c,
    decode: (raw) => raw,
    encode: (v) => v,
    toWire: (v) => v,
    fromWire: (w) => {
      if (typeof w !== "string") {
        throw new PgCanonInvariantError("PGCANON_WIRE_TEXT", "Expected string on wire");
      }
      return w;
    },
  } satisfies PgCodec<string, string>,

  integer: {
    name: "integer",
    pgType: "integer",
    sqlExpr: (c) => `${c}::text`,
    sqlJsonExpr: (c) => c,
    decode: (raw) => parsePgInt32(raw, "integer"),
    encode: (v) => v,
    toWire: (v) => v,
    fromWire: (w) => {
      if (typeof w !== "number" || !Number.isInteger(w)) {
        throw new PgCanonInvariantError("PGCANON_WIRE_INT", "Expected integer number on wire");
      }
      return w;
    },
  } satisfies PgCodec<number, number>,

  smallint: {
    name: "smallint",
    pgType: "smallint",
    sqlExpr: (c) => `${c}::text`,
    sqlJsonExpr: (c) => c,
    decode: (raw) => parsePgInt32(raw, "smallint"),
    encode: (v) => v,
    toWire: (v) => v,
    fromWire: (w) => {
      if (typeof w !== "number" || !Number.isInteger(w)) {
        throw new PgCanonInvariantError(
          "PGCANON_WIRE_SMALLINT",
          "Expected smallint number on wire",
        );
      }
      return w;
    },
  } satisfies PgCodec<number, number>,

  bigint: {
    name: "bigint",
    pgType: "bigint",
    sqlExpr: (c) => `${c}::text`,
    sqlJsonExpr: (c) => `${c}::text`,
    decode: (raw) => parsePgBigInt(raw, "bigint"),
    encode: (v) => v.toString(),
    toWire: (v) => v.toString(),
    fromWire: (w) => {
      if (typeof w !== "string") {
        throw new PgCanonInvariantError("PGCANON_WIRE_BIGINT", "Expected string bigint on wire");
      }
      return parsePgBigInt(w, "wire.bigint");
    },
  } satisfies PgCodec<bigint, string>,

  boolean: {
    name: "boolean",
    pgType: "boolean",
    sqlExpr: (c) => `${c}::text`,
    sqlJsonExpr: (c) => c,
    decode: (raw) => {
      if (raw === "t" || raw === "true") return true;
      if (raw === "f" || raw === "false") return false;
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_BOOLEAN",
        `Unexpected PostgreSQL boolean literal: ${JSON.stringify(raw)}`,
      );
    },
    encode: (v) => v,
    toWire: (v) => v,
    fromWire: (w) => {
      if (typeof w !== "boolean") {
        throw new PgCanonInvariantError("PGCANON_WIRE_BOOL", "Expected boolean on wire");
      }
      return w;
    },
  } satisfies PgCodec<boolean, boolean>,

  timestamptz: {
    name: "timestamptz",
    pgType: "timestamptz",
    sqlExpr: (c) => `app.canonical_instant(${c})`,
    sqlJsonExpr: (c) => `app.canonical_instant(${c})`,
    decode: (raw) => assertCanonicalPgInstant(raw, "timestamptz"),
    encode: (v) => assertCanonicalPgInstant(v, "timestamptz"),
    toWire: (v) => assertCanonicalPgInstant(v, "timestamptz"),
    fromWire: (w) => {
      if (typeof w !== "string") {
        throw new PgCanonInvariantError(
          "PGCANON_WIRE_INSTANT",
          "Expected string PgInstant on wire",
        );
      }
      return assertCanonicalPgInstant(w, "wire.PgInstant");
    },
  } satisfies PgCodec<PgInstant, PgInstant>,

  numeric: {
    name: "numeric",
    pgType: "numeric",
    sqlExpr: (c) => `${c}::text`,
    sqlJsonExpr: (c) => `${c}::text`,
    decode: (raw) => assertFiniteNumeric(raw),
    encode: (v) => assertFiniteNumeric(v),
    toWire: (v) => assertFiniteNumeric(v),
    fromWire: (w) => {
      if (typeof w !== "string") {
        throw new PgCanonInvariantError(
          "PGCANON_WIRE_NUMERIC",
          "Expected string PgNumeric on wire",
        );
      }
      return assertFiniteNumeric(w);
    },
  } satisfies PgCodec<PgNumeric, PgNumeric>,

  jsonb: {
    name: "jsonb",
    pgType: "jsonb",
    sqlExpr: (c) => `${c}::text`,
    sqlJsonExpr: (c) => c,
    decode: (raw) => JSON.parse(raw) as unknown,
    encode: (v) => JSON.stringify(v),
    toWire: (v) => v,
    fromWire: (w) => w,
  } satisfies PgCodec<unknown, unknown>,

  xid8: {
    name: "xid8",
    pgType: "xid8",
    sqlExpr: (c) => `${c}::text`,
    sqlJsonExpr: (c) => `${c}::text`,
    decode: (raw) => raw,
    encode: (v) => v,
    toWire: (v) => v,
    fromWire: (w) => {
      if (typeof w !== "string") {
        throw new PgCanonInvariantError("PGCANON_WIRE_XID8", "Expected string xid8 on wire");
      }
      return w;
    },
  } satisfies PgCodec<string, string>,

  tsvector: {
    name: "tsvector",
    pgType: "tsvector",
    sqlExpr: (c) => `${c}::text`,
    sqlJsonExpr: (c) => `${c}::text`,
    decode: (raw) => raw,
    encode: (v) => v,
    toWire: (v) => v,
    fromWire: (w) => {
      if (typeof w !== "string") {
        throw new PgCanonInvariantError(
          "PGCANON_WIRE_TSVECTOR",
          "Expected string tsvector on wire",
        );
      }
      return w;
    },
  } satisfies PgCodec<string, string>,
} as const;
