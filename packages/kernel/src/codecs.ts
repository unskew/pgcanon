/**
 * Core invariant: Pure, I/O-free whitelist codec registry (`PgCodec`) enforcing
 * lossless `bigint`, canonical microsecond `PgInstant` (`YYYY-MM-DDTHH:MM:SS.ffffffZ`),
 * finite `PgNumeric`, safe-integer `count({ as: "number" })`, honest `sum(bigint)`,
 * typed JSONB arrays, and identical decoding across top-level SQL and nested JSON.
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
  /** SQL projection expression for a top-level column or expression. */
  sqlExpr(colRef: string): string;
  /** SQL projection expression inside `json_build_object(...)` / `to_json(...)`. */
  sqlJsonExpr(colRef: string): string;
  /** Decode raw PostgreSQL text-wire value into domain JS type. */
  decode(raw: string): TValue;
  /** Decode value parsed from PostgreSQL JSON (`json_agg` / `to_json`) into domain JS type. */
  decodeJson(raw: unknown): TValue;
  /** Encode domain JS value into driver bind parameter (never `undefined`). */
  encode(value: TValue): string | number | boolean;
  /** Lossless JSON-safe HTTP / receipt wire encoding. */
  toWire(value: TValue): TWire;
  /** Restore exact domain JS type from wire encoding (e.g. `command_receipts` replay). */
  fromWire(wire: unknown): TValue;
}

export type AnyPgCodec = PgCodec<
  // biome-ignore lint/suspicious/noExplicitAny: covariant codec erasure for AST & schema maps
  any,
  // biome-ignore lint/suspicious/noExplicitAny: covariant wire type erasure for AST & schema maps
  any
>;

/** Registry of kernel-constructed codecs so `expr.sql(codec)` fails closed on arbitrary objects. */
const VALID_CODECS = new WeakSet<object>();

function registerCodec<TValue, TWire>(codec: PgCodec<TValue, TWire>): PgCodec<TValue, TWire> {
  const frozen = Object.freeze(codec);
  VALID_CODECS.add(frozen);
  return frozen;
}

export function isPgCodec(value: unknown): value is AnyPgCodec {
  return typeof value === "object" && value !== null && VALID_CODECS.has(value);
}

export function assertValidCodec(value: unknown, context: string): AnyPgCodec {
  if (!isPgCodec(value)) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_CODEC",
      `Expected a registered @pgcanon/kernel PgCodec for ${context}`,
    );
  }
  return value;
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

function parseSafeCount(raw: string): number {
  const bi = parsePgBigInt(raw, "count");
  if (bi < 0n || bi > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new PgCanonInvariantError(
      "PGCANON_COUNT_OVERFLOW",
      `count({ as: "number" }) overflowed safe integer range: ${raw}`,
    );
  }
  return Number(bi);
}

function expectString(raw: unknown, code: string, label: string): string {
  if (typeof raw !== "string") {
    throw new PgCanonInvariantError(code, `Expected string for ${label}, got ${typeof raw}`);
  }
  return raw;
}

const uuidCodec = registerCodec<string, string>({
  name: "uuid",
  pgType: "uuid",
  sqlExpr: (c) => `${c}::text`,
  sqlJsonExpr: (c) => `${c}::text`,
  decode: (raw) => raw,
  decodeJson: (raw) => expectString(raw, "PGCANON_JSON_UUID", "uuid"),
  encode: (v) => v,
  toWire: (v) => v,
  fromWire: (w) => expectString(w, "PGCANON_WIRE_UUID", "wire.uuid"),
});

const textCodec = registerCodec<string, string>({
  name: "text",
  pgType: "text",
  sqlExpr: (c) => c,
  sqlJsonExpr: (c) => c,
  decode: (raw) => raw,
  decodeJson: (raw) => expectString(raw, "PGCANON_JSON_TEXT", "text"),
  encode: (v) => v,
  toWire: (v) => v,
  fromWire: (w) => expectString(w, "PGCANON_WIRE_TEXT", "wire.text"),
});

const integerCodec = registerCodec<number, number>({
  name: "integer",
  pgType: "integer",
  sqlExpr: (c) => `${c}::text`,
  sqlJsonExpr: (c) => c,
  decode: (raw) => parsePgInt32(raw, "integer"),
  decodeJson: (raw) => {
    if (typeof raw === "number" && Number.isInteger(raw)) return raw;
    if (typeof raw === "string") return parsePgInt32(raw, "integer");
    throw new PgCanonInvariantError("PGCANON_JSON_INT", `Expected integer, got ${typeof raw}`);
  },
  encode: (v) => v,
  toWire: (v) => v,
  fromWire: (w) => {
    if (typeof w !== "number" || !Number.isInteger(w)) {
      throw new PgCanonInvariantError("PGCANON_WIRE_INT", "Expected integer number on wire");
    }
    return w;
  },
});

const smallintCodec = registerCodec<number, number>({
  name: "smallint",
  pgType: "smallint",
  sqlExpr: (c) => `${c}::text`,
  sqlJsonExpr: (c) => c,
  decode: (raw) => parsePgInt32(raw, "smallint"),
  decodeJson: (raw) => {
    if (typeof raw === "number" && Number.isInteger(raw)) return raw;
    if (typeof raw === "string") return parsePgInt32(raw, "smallint");
    throw new PgCanonInvariantError(
      "PGCANON_JSON_SMALLINT",
      `Expected smallint, got ${typeof raw}`,
    );
  },
  encode: (v) => v,
  toWire: (v) => v,
  fromWire: (w) => {
    if (typeof w !== "number" || !Number.isInteger(w)) {
      throw new PgCanonInvariantError("PGCANON_WIRE_SMALLINT", "Expected smallint number on wire");
    }
    return w;
  },
});

const bigintCodec = registerCodec<bigint, string>({
  name: "bigint",
  pgType: "bigint",
  sqlExpr: (c) => `${c}::text`,
  sqlJsonExpr: (c) => `${c}::text`,
  decode: (raw) => parsePgBigInt(raw, "bigint"),
  decodeJson: (raw) => parsePgBigInt(expectString(raw, "PGCANON_JSON_BIGINT", "bigint"), "bigint"),
  encode: (v) => v.toString(),
  toWire: (v) => v.toString(),
  fromWire: (w) =>
    parsePgBigInt(expectString(w, "PGCANON_WIRE_BIGINT", "wire.bigint"), "wire.bigint"),
});

const countNumberCodec = registerCodec<number, number>({
  name: "integer",
  pgType: "bigint",
  sqlExpr: (c) => `(${c})::text`,
  sqlJsonExpr: (c) => `(${c})::text`,
  decode: (raw) => parseSafeCount(raw),
  decodeJson: (raw) => {
    if (typeof raw === "string") return parseSafeCount(raw);
    if (typeof raw === "number" && Number.isSafeInteger(raw) && raw >= 0) return raw;
    throw new PgCanonInvariantError(
      "PGCANON_JSON_COUNT_NUMBER",
      `Expected string or safe integer count, got ${typeof raw}`,
    );
  },
  encode: (v) => v,
  toWire: (v) => v,
  fromWire: (w) => {
    if (typeof w !== "number" || !Number.isSafeInteger(w) || w < 0) {
      throw new PgCanonInvariantError(
        "PGCANON_WIRE_COUNT_NUMBER",
        "Expected non-negative safe integer count on wire",
      );
    }
    return w;
  },
});

const booleanCodec = registerCodec<boolean, boolean>({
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
  decodeJson: (raw) => {
    if (typeof raw === "boolean") return raw;
    throw new PgCanonInvariantError("PGCANON_JSON_BOOL", `Expected boolean, got ${typeof raw}`);
  },
  encode: (v) => v,
  toWire: (v) => v,
  fromWire: (w) => {
    if (typeof w !== "boolean") {
      throw new PgCanonInvariantError("PGCANON_WIRE_BOOL", "Expected boolean on wire");
    }
    return w;
  },
});

const timestamptzCodec = registerCodec<PgInstant, PgInstant>({
  name: "timestamptz",
  pgType: "timestamptz",
  sqlExpr: (c) => `app.canonical_instant(${c})`,
  sqlJsonExpr: (c) => `app.canonical_instant(${c})`,
  decode: (raw) => assertCanonicalPgInstant(raw, "timestamptz"),
  decodeJson: (raw) =>
    assertCanonicalPgInstant(
      expectString(raw, "PGCANON_JSON_INSTANT", "timestamptz"),
      "timestamptz",
    ),
  encode: (v) => assertCanonicalPgInstant(v, "timestamptz"),
  toWire: (v) => assertCanonicalPgInstant(v, "timestamptz"),
  fromWire: (w) =>
    assertCanonicalPgInstant(
      expectString(w, "PGCANON_WIRE_INSTANT", "wire.PgInstant"),
      "wire.PgInstant",
    ),
});

const numericCodec = registerCodec<PgNumeric, PgNumeric>({
  name: "numeric",
  pgType: "numeric",
  sqlExpr: (c) => `${c}::text`,
  sqlJsonExpr: (c) => `${c}::text`,
  decode: (raw) => assertFiniteNumeric(raw),
  decodeJson: (raw) => assertFiniteNumeric(expectString(raw, "PGCANON_JSON_NUMERIC", "numeric")),
  encode: (v) => assertFiniteNumeric(v),
  toWire: (v) => assertFiniteNumeric(v),
  fromWire: (w) => assertFiniteNumeric(expectString(w, "PGCANON_WIRE_NUMERIC", "wire.PgNumeric")),
});

const jsonbCodec = registerCodec<unknown, unknown>({
  name: "jsonb",
  pgType: "jsonb",
  sqlExpr: (c) => `${c}::text`,
  sqlJsonExpr: (c) => c,
  decode: (raw) => JSON.parse(raw) as unknown,
  decodeJson: (raw) => raw,
  encode: (v) => JSON.stringify(v),
  toWire: (v) => v,
  fromWire: (w) => w,
});

const xid8Codec = registerCodec<string, string>({
  name: "xid8",
  pgType: "xid8",
  sqlExpr: (c) => `${c}::text`,
  sqlJsonExpr: (c) => `${c}::text`,
  decode: (raw) => raw,
  decodeJson: (raw) => expectString(raw, "PGCANON_JSON_XID8", "xid8"),
  encode: (v) => v,
  toWire: (v) => v,
  fromWire: (w) => expectString(w, "PGCANON_WIRE_XID8", "wire.xid8"),
});

const tsvectorCodec = registerCodec<string, string>({
  name: "tsvector",
  pgType: "tsvector",
  sqlExpr: (c) => `${c}::text`,
  sqlJsonExpr: (c) => `${c}::text`,
  decode: (raw) => raw,
  decodeJson: (raw) => expectString(raw, "PGCANON_JSON_TSVECTOR", "tsvector"),
  encode: (v) => v,
  toWire: (v) => v,
  fromWire: (w) => expectString(w, "PGCANON_WIRE_TSVECTOR", "wire.tsvector"),
});

function createEnumCodec<const TValues extends readonly [string, ...string[]]>(
  ...allowed: TValues
): PgCodec<TValues[number], TValues[number]> {
  const allowedSet = new Set<string>(allowed);
  const check = (raw: string, code: string): TValues[number] => {
    if (!allowedSet.has(raw)) {
      throw new PgCanonInvariantError(
        code,
        `Value ${JSON.stringify(raw)} is not in enum [${allowed.join(", ")}]`,
      );
    }
    return raw as TValues[number];
  };
  return registerCodec<TValues[number], TValues[number]>({
    name: "text",
    pgType: "text",
    sqlExpr: (c) => c,
    sqlJsonExpr: (c) => c,
    decode: (raw) => check(raw, "PGCANON_INVALID_ENUM"),
    decodeJson: (raw) =>
      check(expectString(raw, "PGCANON_JSON_ENUM", "enum"), "PGCANON_INVALID_ENUM"),
    encode: (v) => check(v, "PGCANON_INVALID_ENUM"),
    toWire: (v) => check(v, "PGCANON_INVALID_ENUM"),
    fromWire: (w) => check(expectString(w, "PGCANON_WIRE_ENUM", "wire.enum"), "PGCANON_WIRE_ENUM"),
  });
}

function createJsonArrayCodec<TItem, TItemWire>(
  itemCodec: PgCodec<TItem, TItemWire>,
): PgCodec<readonly TItem[], readonly TItemWire[]> {
  assertValidCodec(itemCodec, "codecs.jsonArray(itemCodec)");
  const decodeElements = (arr: unknown, label: string): readonly TItem[] => {
    if (!Array.isArray(arr)) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_JSON_ARRAY",
        `Expected JSON array for ${label}`,
      );
    }
    return arr.map((item) => itemCodec.decodeJson(item));
  };
  return registerCodec<readonly TItem[], readonly TItemWire[]>({
    name: "jsonb",
    pgType: "jsonb",
    sqlExpr: (c) => `${c}::text`,
    sqlJsonExpr: (c) => c,
    decode: (raw) => decodeElements(JSON.parse(raw), "jsonArray"),
    decodeJson: (raw) => decodeElements(raw, "jsonArray"),
    encode: (items) => JSON.stringify(items.map((item) => itemCodec.toWire(item))),
    toWire: (items) => items.map((item) => itemCodec.toWire(item)),
    fromWire: (wire) => {
      if (!Array.isArray(wire)) {
        throw new PgCanonInvariantError("PGCANON_WIRE_JSON_ARRAY", "Expected array on wire");
      }
      return wire.map((item) => itemCodec.fromWire(item));
    },
  });
}

export const codecs = {
  uuid: uuidCodec,
  text: textCodec,
  integer: integerCodec,
  smallint: smallintCodec,
  bigint: bigintCodec,
  boolean: booleanCodec,
  timestamptz: timestamptzCodec,
  numeric: numericCodec,
  jsonb: jsonbCodec,
  xid8: xid8Codec,
  tsvector: tsvectorCodec,
  count: bigintCodec,
  countNumber: countNumberCodec,
  sumBigInt: numericCodec,
  enum: createEnumCodec,
  jsonArray: createJsonArrayCodec,
} as const;
