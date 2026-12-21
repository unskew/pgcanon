/**
 * Core invariant: Pure, I/O-free whitelist codec registry (`PgCodec`) enforcing
 * lossless `bigint`, canonical microsecond `PgInstant` (`YYYY-MM-DDTHH:MM:SS.ffffffZ`),
 * finite `PgNumeric`, safe-integer `count({ as: "number" })`, honest `sum(bigint)`,
 * typed JSONB arrays, and identical decoding across top-level SQL and nested JSON.
 */

import { assertCanonicalPgInstant, isValidGregorianDate, parsePgBigInt } from "./canonical-json.js";
import { PgCanonInvariantError } from "./errors.js";
import { assertPgTypeName } from "./sql-ident.js";
import type { PgInstant } from "./types.js";

/** Finite decimal string representation (rejecting NaN / ±Infinity by default). */
export type PgNumeric = string;

export type PgCodecName =
  | "uuid"
  | "text"
  | "integer"
  | "smallint"
  | "bigint"
  | "double precision"
  | "boolean"
  | "timestamptz"
  | "date"
  | "bytea"
  | "interval"
  | "text[]"
  | "uuid[]"
  | "tstzrange"
  | "enum"
  | "numeric"
  | "jsonb"
  | "xid8"
  | "tsvector"
  | (string & {});

export interface PgCodec<TValue = unknown, TWire = unknown> {
  readonly name: PgCodecName;
  readonly pgType: string;
  /** Optional PostgreSQL `pg_type.typdelim` array element delimiter (`","` default, `";"` for `box`). */
  readonly arrayDelimiter?: "," | ";" | undefined;
  /** SQL projection expression for a top-level column or expression. */
  readonly sqlExpr: (colRef: string) => string;
  /** SQL projection expression inside `json_build_object(...)` / `to_json(...)`. */
  readonly sqlJsonExpr: (colRef: string) => string;
  /** Decode raw PostgreSQL text-wire value into domain JS type. */
  readonly decode: (raw: string) => TValue;
  /** Decode value parsed from PostgreSQL JSON (`json_agg` / `to_json`) into domain JS type. */
  readonly decodeJson: (raw: unknown) => TValue;
  /** Encode domain JS value into driver bind parameter (never `undefined`). */
  readonly encode: (value: TValue) => string | number | boolean;
  /** Lossless JSON-safe HTTP / receipt wire encoding. */
  readonly toWire: (value: TValue) => TWire;
  /** Restore exact domain JS type from wire encoding (e.g. `command_receipts` replay). */
  readonly fromWire: (wire: unknown) => TValue;
}

export type AnyPgCodec = PgCodec<
  // biome-ignore lint/suspicious/noExplicitAny: covariant codec erasure for AST & schema maps
  any,
  // biome-ignore lint/suspicious/noExplicitAny: covariant wire type erasure for AST & schema maps
  any
>;

/** Registry of kernel-constructed codecs so `expr.sql(codec)` fails closed on arbitrary objects. */
const VALID_CODECS = new WeakSet<object>();
/** Tracks user-defined codecs from `defineCodec` whose wire/JS representations may be array/tuple-shaped. */
const CUSTOM_CODECS = new WeakSet<object>();

function registerCodec<TValue, TWire>(
  codec: PgCodec<TValue, TWire>,
  options?: { readonly custom?: boolean },
): PgCodec<TValue, TWire> {
  const frozen = Object.freeze(codec);
  VALID_CODECS.add(frozen);
  if (options?.custom === true) {
    CUSTOM_CODECS.add(frozen);
  }
  return frozen;
}

export function isPgCodec(value: unknown): value is AnyPgCodec {
  return typeof value === "object" && value !== null && VALID_CODECS.has(value);
}

export function assertValidCodec(value: unknown, context: string): AnyPgCodec {
  if (!isPgCodec(value)) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_CODEC",
      `Expected a registered @pgcanon/core PgCodec for ${context}`,
    );
  }
  return value;
}

const FINITE_NUMERIC_RE = /^-?(?:\d+(?:\.\d+)?|\.\d+)$/;

function assertFiniteNumeric(raw: string): PgNumeric {
  if (typeof raw !== "string" || !FINITE_NUMERIC_RE.test(raw)) {
    throw new PgCanonInvariantError(
      "PGCANON_NON_FINITE_NUMERIC",
      `Non-finite or invalid numeric literal rejected by PgNumeric codec: ${JSON.stringify(raw)}`,
    );
  }
  return raw;
}

const INT32_MIN = -2147483648;
const INT32_MAX = 2147483647;
const INT16_MIN = -32768;
const INT16_MAX = 32767;
const INT64_MIN = -9223372036854775808n;
const INT64_MAX = 9223372036854775807n;
const UINT64_MAX = 18446744073709551615n;

function assertIntInRange(
  raw: unknown,
  min: number,
  max: number,
  code: string,
  label: string,
): number {
  if (typeof raw !== "number" || !Number.isInteger(raw) || raw < min || raw > max) {
    throw new PgCanonInvariantError(
      code,
      `Expected ${label} integer in [${min}, ${max}], got ${String(raw)}`,
    );
  }
  return Object.is(raw, -0) ? 0 : raw;
}

function parsePgIntInRange(
  raw: string,
  min: number,
  max: number,
  code: string,
  label: string,
): number {
  if (typeof raw !== "string") {
    throw new PgCanonInvariantError(
      code,
      `Expected ${label} integer string in [${min}, ${max}], got ${typeof raw}`,
    );
  }
  const trimmed = raw.trim();
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(parsed) || String(parsed) !== trimmed || parsed < min || parsed > max) {
    throw new PgCanonInvariantError(
      code,
      `Expected ${label} integer string in [${min}, ${max}], got ${JSON.stringify(raw)}`,
    );
  }
  return parsed;
}

function assertSafeCountNumber(raw: unknown, code: string, label: string): number {
  if (typeof raw !== "number" || !Number.isSafeInteger(raw) || raw < 0) {
    throw new PgCanonInvariantError(
      code,
      `Expected non-negative safe integer for ${label}, got ${String(raw)}`,
    );
  }
  return Object.is(raw, -0) ? 0 : raw;
}

function assertBigIntInInt64Range(raw: unknown, code: string, label: string): bigint {
  if (typeof raw !== "bigint") {
    throw new PgCanonInvariantError(code, `Expected bigint for ${label}, got ${typeof raw}`);
  }
  if (raw < INT64_MIN || raw > INT64_MAX) {
    throw new PgCanonInvariantError(
      code,
      `Expected signed 64-bit PostgreSQL bigint in [${INT64_MIN}, ${INT64_MAX}] for ${label}, got ${raw.toString()}`,
    );
  }
  return raw;
}

function parsePgInt64(raw: string, code: string, label: string): bigint {
  const bi = parsePgBigInt(raw, label);
  if (bi < INT64_MIN || bi > INT64_MAX) {
    throw new PgCanonInvariantError(
      code,
      `Expected signed 64-bit PostgreSQL bigint in [${INT64_MIN}, ${INT64_MAX}] for ${label}, got ${JSON.stringify(raw)}`,
    );
  }
  return bi;
}

function assertPgXid8(raw: unknown, code: string, label: string): string {
  const s = expectString(raw, code, label);
  if (!/^\d+$/.test(s)) {
    throw new PgCanonInvariantError(
      code,
      `Expected unsigned 64-bit xid8 decimal string for ${label}, got ${JSON.stringify(s)}`,
    );
  }
  const bi = BigInt(s);
  if (bi < 0n || bi > UINT64_MAX) {
    throw new PgCanonInvariantError(
      code,
      `Expected unsigned 64-bit xid8 in [0, ${UINT64_MAX}] for ${label}, got ${JSON.stringify(s)}`,
    );
  }
  return bi.toString();
}

function assertBooleanValue(raw: unknown, code: string, label: string): boolean {
  if (typeof raw !== "boolean") {
    throw new PgCanonInvariantError(code, `Expected boolean for ${label}, got ${typeof raw}`);
  }
  return raw;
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

/**
 * Validates that a JavaScript string is lossless UTF-8 for PostgreSQL `text` / `jsonb`:
 * rejects unpaired UTF-16 surrogates (which silently turn into `U+FFFD` replacement
 * characters during UTF-8 protocol encoding) and embedded NUL bytes (`\0`, forbidden
 * by PostgreSQL UTF-8 encoding).
 */
function assertWellFormedPgText(raw: unknown, code: string, label: string): string {
  const s = expectString(raw, code, label);
  if (!s.isWellFormed()) {
    throw new PgCanonInvariantError(
      code,
      `Unpaired UTF-16 surrogate rejected by lossless PostgreSQL text codec for ${label}`,
    );
  }
  if (s.includes("\0")) {
    throw new PgCanonInvariantError(
      code,
      `Embedded NUL (U+0000) byte rejected by PostgreSQL UTF-8 text codec for ${label}`,
    );
  }
  return s;
}

const uuidCodec = registerCodec<string, string>({
  name: "uuid",
  pgType: "uuid",
  sqlExpr: (c) => `${c}::text`,
  sqlJsonExpr: (c) => `${c}::text`,
  decode: (raw) => assertUuidString(raw, "PGCANON_INVALID_UUID", "uuid"),
  decodeJson: (raw) =>
    assertUuidString(expectString(raw, "PGCANON_JSON_UUID", "uuid"), "PGCANON_JSON_UUID", "uuid"),
  encode: (v) => assertUuidString(v, "PGCANON_INVALID_UUID", "uuid"),
  toWire: (v) => assertUuidString(v, "PGCANON_INVALID_UUID", "uuid"),
  fromWire: (w) =>
    assertUuidString(
      expectString(w, "PGCANON_WIRE_UUID", "wire.uuid"),
      "PGCANON_WIRE_UUID",
      "wire.uuid",
    ),
});

const textCodec = registerCodec<string, string>({
  name: "text",
  pgType: "text",
  sqlExpr: (c) => c,
  sqlJsonExpr: (c) => c,
  decode: (raw) => assertWellFormedPgText(raw, "PGCANON_INVALID_TEXT", "text"),
  decodeJson: (raw) => assertWellFormedPgText(raw, "PGCANON_JSON_TEXT", "text"),
  encode: (v) => assertWellFormedPgText(v, "PGCANON_INVALID_TEXT", "text"),
  toWire: (v) => assertWellFormedPgText(v, "PGCANON_INVALID_TEXT", "text"),
  fromWire: (w) => assertWellFormedPgText(w, "PGCANON_WIRE_TEXT", "wire.text"),
});

const integerCodec = registerCodec<number, number>({
  name: "integer",
  pgType: "integer",
  sqlExpr: (c) => `${c}::text`,
  sqlJsonExpr: (c) => c,
  decode: (raw) =>
    parsePgIntInRange(raw, INT32_MIN, INT32_MAX, "PGCANON_INVALID_INTEGER", "integer"),
  decodeJson: (raw) => {
    if (typeof raw === "number") {
      return assertIntInRange(raw, INT32_MIN, INT32_MAX, "PGCANON_JSON_INT", "integer");
    }
    if (typeof raw === "string") {
      return parsePgIntInRange(raw, INT32_MIN, INT32_MAX, "PGCANON_JSON_INT", "integer");
    }
    throw new PgCanonInvariantError("PGCANON_JSON_INT", `Expected integer, got ${typeof raw}`);
  },
  encode: (v) => assertIntInRange(v, INT32_MIN, INT32_MAX, "PGCANON_INVALID_INTEGER", "integer"),
  toWire: (v) => assertIntInRange(v, INT32_MIN, INT32_MAX, "PGCANON_INVALID_INTEGER", "integer"),
  fromWire: (w) => assertIntInRange(w, INT32_MIN, INT32_MAX, "PGCANON_WIRE_INT", "wire.integer"),
});

const smallintCodec = registerCodec<number, number>({
  name: "smallint",
  pgType: "smallint",
  sqlExpr: (c) => `${c}::text`,
  sqlJsonExpr: (c) => c,
  decode: (raw) =>
    parsePgIntInRange(raw, INT16_MIN, INT16_MAX, "PGCANON_INVALID_INTEGER", "smallint"),
  decodeJson: (raw) => {
    if (typeof raw === "number") {
      return assertIntInRange(raw, INT16_MIN, INT16_MAX, "PGCANON_JSON_SMALLINT", "smallint");
    }
    if (typeof raw === "string") {
      return parsePgIntInRange(raw, INT16_MIN, INT16_MAX, "PGCANON_JSON_SMALLINT", "smallint");
    }
    throw new PgCanonInvariantError(
      "PGCANON_JSON_SMALLINT",
      `Expected smallint, got ${typeof raw}`,
    );
  },
  encode: (v) => assertIntInRange(v, INT16_MIN, INT16_MAX, "PGCANON_INVALID_SMALLINT", "smallint"),
  toWire: (v) => assertIntInRange(v, INT16_MIN, INT16_MAX, "PGCANON_INVALID_SMALLINT", "smallint"),
  fromWire: (w) =>
    assertIntInRange(w, INT16_MIN, INT16_MAX, "PGCANON_WIRE_SMALLINT", "wire.smallint"),
});

const bigintCodec = registerCodec<bigint, string>({
  name: "bigint",
  pgType: "bigint",
  sqlExpr: (c) => `${c}::text`,
  sqlJsonExpr: (c) => `${c}::text`,
  decode: (raw) => parsePgInt64(raw, "PGCANON_INVALID_BIGINT", "bigint"),
  decodeJson: (raw) =>
    parsePgInt64(
      expectString(raw, "PGCANON_JSON_BIGINT", "bigint"),
      "PGCANON_JSON_BIGINT",
      "bigint",
    ),
  encode: (v) => assertBigIntInInt64Range(v, "PGCANON_INVALID_BIGINT", "bigint").toString(),
  toWire: (v) => assertBigIntInInt64Range(v, "PGCANON_INVALID_BIGINT", "bigint").toString(),
  fromWire: (w) =>
    parsePgInt64(
      expectString(w, "PGCANON_WIRE_BIGINT", "wire.bigint"),
      "PGCANON_WIRE_BIGINT",
      "wire.bigint",
    ),
});

const FINITE_DOUBLE_RE = /^-?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$/;

function assertFiniteDouble(raw: unknown, code: string, label: string): number {
  if (typeof raw !== "number" || !Number.isFinite(raw)) {
    throw new PgCanonInvariantError(
      code,
      `Expected finite IEEE-754 number for ${label}, got ${String(raw)}`,
    );
  }
  return raw;
}

function parsePgDouble(raw: string, code: string, label: string): number {
  const trimmed = raw.trim();
  if (!FINITE_DOUBLE_RE.test(trimmed)) {
    throw new PgCanonInvariantError(
      code,
      `Non-finite or invalid double precision literal for ${label}: ${JSON.stringify(raw)}`,
    );
  }
  const parsed = Number(trimmed);
  if (!Number.isFinite(parsed)) {
    throw new PgCanonInvariantError(
      code,
      `Non-finite double precision value for ${label}: ${JSON.stringify(raw)}`,
    );
  }
  return parsed;
}

const doublePrecisionCodec = registerCodec<number, number>({
  name: "double precision",
  pgType: "double precision",
  sqlExpr: (c) => `${c}::text`,
  sqlJsonExpr: (c) => c,
  decode: (raw) => parsePgDouble(raw, "PGCANON_INVALID_DOUBLE", "double precision"),
  decodeJson: (raw) => {
    if (typeof raw === "number") {
      return assertFiniteDouble(raw, "PGCANON_JSON_DOUBLE", "double precision");
    }
    if (typeof raw === "string") {
      return parsePgDouble(raw, "PGCANON_JSON_DOUBLE", "double precision");
    }
    throw new PgCanonInvariantError(
      "PGCANON_JSON_DOUBLE",
      `Expected finite number for double precision, got ${typeof raw}`,
    );
  },
  encode: (v) => assertFiniteDouble(v, "PGCANON_NON_FINITE_DOUBLE", "double precision"),
  toWire: (v) => assertFiniteDouble(v, "PGCANON_NON_FINITE_DOUBLE", "double precision"),
  fromWire: (w) => assertFiniteDouble(w, "PGCANON_WIRE_DOUBLE", "wire.double precision"),
});

const countNumberCodec = registerCodec<number, number>({
  name: "integer",
  pgType: "bigint",
  sqlExpr: (c) => `(${c})::text`,
  sqlJsonExpr: (c) => `(${c})::text`,
  decode: (raw) => parseSafeCount(raw),
  decodeJson: (raw) => {
    if (typeof raw === "string") return parseSafeCount(raw);
    return assertSafeCountNumber(raw, "PGCANON_JSON_COUNT_NUMBER", "countNumber");
  },
  encode: (v) => assertSafeCountNumber(v, "PGCANON_INVALID_COUNT_NUMBER", "countNumber"),
  toWire: (v) => assertSafeCountNumber(v, "PGCANON_INVALID_COUNT_NUMBER", "countNumber"),
  fromWire: (w) => assertSafeCountNumber(w, "PGCANON_WIRE_COUNT_NUMBER", "wire.countNumber"),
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
  decodeJson: (raw) => assertBooleanValue(raw, "PGCANON_JSON_BOOL", "boolean"),
  encode: (v) => assertBooleanValue(v, "PGCANON_INVALID_BOOLEAN", "boolean"),
  toWire: (v) => assertBooleanValue(v, "PGCANON_INVALID_BOOLEAN", "boolean"),
  fromWire: (w) => assertBooleanValue(w, "PGCANON_WIRE_BOOL", "wire.boolean"),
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

function materializeStrictJsonValue(
  value: unknown,
  code: string,
  label: string,
  ancestors: Set<object> = new Set(),
): unknown {
  if (value === null) return null;
  switch (typeof value) {
    case "boolean":
      return value;
    case "string":
      return assertWellFormedPgText(value, code, label);
    case "number":
      if (!Number.isFinite(value)) {
        throw new PgCanonInvariantError(
          code,
          `Non-finite number (${String(value)}) is not valid JSON for ${label}`,
        );
      }
      return value;
    case "object": {
      if (ancestors.has(value)) {
        throw new PgCanonInvariantError(
          code,
          `Cyclic object reference is not valid JSON for ${label}`,
        );
      }
      ancestors.add(value);
      try {
        if (Array.isArray(value)) {
          if (Object.getPrototypeOf(value) !== Array.prototype) {
            throw new PgCanonInvariantError(
              code,
              `Array subclass is forbidden for ${label}; materialize a plain array before storing in jsonb/receipts`,
            );
          }
          if (Object.getOwnPropertySymbols(value).length > 0) {
            throw new PgCanonInvariantError(
              code,
              `Symbol-keyed property on array is forbidden for ${label}; materialize a plain array before storing in jsonb/receipts`,
            );
          }
          const len = value.length;
          for (const ownKey of Object.getOwnPropertyNames(value)) {
            if (ownKey === "length") continue;
            const idxNum = Number(ownKey);
            if (
              !Number.isInteger(idxNum) ||
              idxNum < 0 ||
              idxNum >= len ||
              String(idxNum) !== ownKey
            ) {
              throw new PgCanonInvariantError(
                code,
                `Extra own property ${JSON.stringify(ownKey)} on array is forbidden for ${label}; materialize a plain array before storing in jsonb/receipts`,
              );
            }
          }
          const out: unknown[] = new Array<unknown>(len);
          for (let idx = 0; idx < len; idx += 1) {
            const desc = Object.getOwnPropertyDescriptor(value, idx);
            if (desc === undefined) {
              throw new PgCanonInvariantError(
                code,
                `Sparse array hole at ${label}[${idx}] is not valid JSON`,
              );
            }
            if (desc.get !== undefined || desc.set !== undefined || !("value" in desc)) {
              throw new PgCanonInvariantError(
                code,
                `Accessor property at ${label}[${idx}] is forbidden in JSON; materialize plain data values before storing in jsonb/receipts`,
              );
            }
            out[idx] = materializeStrictJsonValue(desc.value, code, `${label}[${idx}]`, ancestors);
          }
          return out;
        }
        const proto: unknown = Object.getPrototypeOf(value);
        if (proto !== Object.prototype && proto !== null) {
          const ctorName =
            typeof (value as { constructor?: { name?: unknown } }).constructor?.name === "string"
              ? String((value as { constructor?: { name?: unknown } }).constructor?.name)
              : "Object";
          throw new PgCanonInvariantError(
            code,
            `Non-plain JSON object (${ctorName}) is forbidden for ${label}; serialize explicitly before storing in jsonb/receipts`,
          );
        }
        const record = value as Record<string, unknown>;
        const out: Record<string, unknown> = {};
        for (const k of Object.keys(record)) {
          const desc = Object.getOwnPropertyDescriptor(record, k);
          if (desc === undefined) continue;
          assertWellFormedPgText(k, code, `${label} key`);
          if (desc.get !== undefined || desc.set !== undefined || !("value" in desc)) {
            throw new PgCanonInvariantError(
              code,
              `Accessor property "${k}" is forbidden in JSON for ${label}; materialize plain data values before storing in jsonb/receipts`,
            );
          }
          const v = desc.value;
          if (v === undefined) {
            throw new PgCanonInvariantError(
              code,
              `Undefined property "${k}" is not valid JSON for ${label}; omit the key or pass null`,
            );
          }
          Object.defineProperty(out, k, {
            value: materializeStrictJsonValue(v, code, `${label}.${k}`, ancestors),
            enumerable: true,
            writable: true,
            configurable: true,
          });
        }
        return out;
      } finally {
        ancestors.delete(value);
      }
    }
    default:
      throw new PgCanonInvariantError(
        code,
        `Unsupported JSON value type "${typeof value}" for ${label}`,
      );
  }
}

const jsonbCodec = registerCodec<unknown, unknown>({
  name: "jsonb",
  pgType: "jsonb",
  sqlExpr: (c) => `${c}::text`,
  sqlJsonExpr: (c) => c,
  decode: (raw) =>
    materializeStrictJsonValue(
      JSON.parse(expectString(raw, "PGCANON_INVALID_JSONB", "jsonb")) as unknown,
      "PGCANON_INVALID_JSONB",
      "jsonb",
    ),
  decodeJson: (raw) => materializeStrictJsonValue(raw, "PGCANON_JSON_JSONB", "jsonb"),
  encode: (v) => JSON.stringify(materializeStrictJsonValue(v, "PGCANON_INVALID_JSONB", "jsonb")),
  toWire: (v) => materializeStrictJsonValue(v, "PGCANON_INVALID_JSONB", "jsonb"),
  fromWire: (w) => materializeStrictJsonValue(w, "PGCANON_WIRE_JSONB", "wire.jsonb"),
});

const xid8Codec = registerCodec<string, string>({
  name: "xid8",
  pgType: "xid8",
  sqlExpr: (c) => `${c}::text`,
  sqlJsonExpr: (c) => `${c}::text`,
  decode: (raw) => assertPgXid8(raw, "PGCANON_INVALID_XID8", "xid8"),
  decodeJson: (raw) => assertPgXid8(raw, "PGCANON_JSON_XID8", "xid8"),
  encode: (v) => assertPgXid8(v, "PGCANON_INVALID_XID8", "xid8"),
  toWire: (v) => assertPgXid8(v, "PGCANON_INVALID_XID8", "xid8"),
  fromWire: (w) => assertPgXid8(w, "PGCANON_WIRE_XID8", "wire.xid8"),
});

const tsvectorCodec = registerCodec<string, string>({
  name: "tsvector",
  pgType: "tsvector",
  sqlExpr: (c) => `${c}::text`,
  sqlJsonExpr: (c) => `${c}::text`,
  decode: (raw) => assertWellFormedPgText(raw, "PGCANON_INVALID_TSVECTOR", "tsvector"),
  decodeJson: (raw) => assertWellFormedPgText(raw, "PGCANON_JSON_TSVECTOR", "tsvector"),
  encode: (v) => assertWellFormedPgText(v, "PGCANON_INVALID_TSVECTOR", "tsvector"),
  toWire: (v) => assertWellFormedPgText(v, "PGCANON_INVALID_TSVECTOR", "tsvector"),
  fromWire: (w) => assertWellFormedPgText(w, "PGCANON_WIRE_TSVECTOR", "wire.tsvector"),
});

const CODEC_HOOK_NAMES = [
  "sqlExpr",
  "sqlJsonExpr",
  "decode",
  "decodeJson",
  "encode",
  "toWire",
  "fromWire",
] as const;

/**
 * Validates and registers a custom `PgCodec` in the module-private `WeakSet` so
 * application-defined codecs work everywhere built-ins do while forged or
 * deserialized objects still fail closed at `assertValidCodec`.
 */
export function defineCodec<TValue, TWire>(spec: PgCodec<TValue, TWire>): PgCodec<TValue, TWire> {
  if (typeof spec !== "object" || spec === null) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_CODEC",
      "defineCodec(spec) requires a non-null codec specification object",
    );
  }
  if (typeof spec.name !== "string" || spec.name.trim().length === 0) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_CODEC",
      `defineCodec(spec) requires a non-empty name, got ${JSON.stringify(spec.name)}`,
    );
  }
  const pgType = assertPgTypeName(spec.pgType, `defineCodec(${spec.name}).pgType`);
  if (
    spec.arrayDelimiter !== undefined &&
    spec.arrayDelimiter !== "," &&
    spec.arrayDelimiter !== ";"
  ) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_CODEC",
      `defineCodec(${spec.name}) arrayDelimiter must be "," or ";", got ${JSON.stringify(spec.arrayDelimiter)}`,
    );
  }
  const normalizedBase = pgType.toLowerCase().replace(/^pg_catalog\./, "");
  const arrayDelimiter: "," | ";" | undefined =
    spec.arrayDelimiter ?? (normalizedBase === "box" ? ";" : undefined);
  for (const hook of CODEC_HOOK_NAMES) {
    if (typeof spec[hook] !== "function") {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_CODEC",
        `defineCodec(${spec.name}) requires function hook "${hook}"`,
      );
    }
  }
  return registerCodec<TValue, TWire>(
    {
      name: spec.name.trim(),
      pgType,
      ...(arrayDelimiter !== undefined ? { arrayDelimiter } : {}),
      sqlExpr: spec.sqlExpr,
      sqlJsonExpr: spec.sqlJsonExpr,
      decode: spec.decode,
      decodeJson: spec.decodeJson,
      encode: spec.encode,
      toWire: spec.toWire,
      fromWire: spec.fromWire,
    },
    { custom: true },
  );
}

const DATE_RE = /^(\d{4})-(\d{2})-(\d{2})$/;
const BYTEA_HEX_RE = /^\\x(?:[0-9a-f]{2})*$/i;
// Matches PostgreSQL's `DecodeISO8601Interval` grammar (`intervalstyle = 'iso_8601'`):
// signs belong on individual components (e.g. `P-1DT-2H`, `PT-1.123456S`), never before `P`.
const INTERVAL_ISO_RE =
  /^P(?:[+-]?\d+Y)?(?:[+-]?\d+M)?(?:[+-]?\d+W)?(?:[+-]?\d+D)?(?:T(?:[+-]?\d+H)?(?:[+-]?\d+M)?(?:[+-]?\d+(?:\.(\d+))?S)?)?$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const TSTZRANGE_RE =
  /^([[(])(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z)?,(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z)?([\])])$/;

function assertIsoDate(raw: string, code: string, label: string): string {
  if (typeof raw !== "string") {
    throw new PgCanonInvariantError(
      code,
      `Expected YYYY-MM-DD date string for ${label}, got ${typeof raw}`,
    );
  }
  const m = DATE_RE.exec(raw);
  if (m === null) {
    throw new PgCanonInvariantError(
      code,
      `Expected YYYY-MM-DD date for ${label}, got ${JSON.stringify(raw)}`,
    );
  }
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  if (!isValidGregorianDate(year, month, day)) {
    throw new PgCanonInvariantError(
      code,
      `Invalid calendar date for ${label}: ${JSON.stringify(raw)}`,
    );
  }
  return raw;
}

function assertByteaHex(raw: string, code: string, label: string): string {
  if (typeof raw !== "string" || !BYTEA_HEX_RE.test(raw)) {
    throw new PgCanonInvariantError(
      code,
      `Expected lossless hex bytea (\\x...) for ${label}, got ${JSON.stringify(raw)}`,
    );
  }
  return raw.toLowerCase();
}

function assertIsoInterval(raw: string, code: string, label: string): string {
  if (typeof raw !== "string") {
    throw new PgCanonInvariantError(
      code,
      `Expected ISO-8601 interval for ${label}, got ${JSON.stringify(raw)}`,
    );
  }
  const m = INTERVAL_ISO_RE.exec(raw);
  if (m === null || raw.endsWith("T") || !/\d/.test(raw)) {
    throw new PgCanonInvariantError(
      code,
      `Expected ISO-8601 interval for ${label}, got ${JSON.stringify(raw)}`,
    );
  }
  const frac = m[1];
  if (frac !== undefined && frac.length > 6) {
    // PostgreSQL `interval` stores integer microseconds (6 fractional second digits).
    // Reject any non-zero sub-microsecond digit that PostgreSQL would silently round away,
    // and canonicalize excess trailing zeroes past 6 fractional digits losslessly.
    if (!/^0*$/.test(frac.slice(6))) {
      throw new PgCanonInvariantError(
        code,
        `Interval ${label} exceeds PostgreSQL microsecond precision (at most 6 fractional second digits): ${JSON.stringify(raw)}`,
      );
    }
    const dotIdx = raw.lastIndexOf(".");
    return `${raw.slice(0, dotIdx + 1)}${frac.slice(0, 6)}S`;
  }
  return raw;
}

function assertUuidString(raw: string, code: string, label: string): string {
  if (typeof raw !== "string" || !UUID_RE.test(raw)) {
    throw new PgCanonInvariantError(
      code,
      `Expected UUID string for ${label}, got ${JSON.stringify(raw)}`,
    );
  }
  return raw.toLowerCase();
}

function assertTstzRange(raw: string, code: string, label: string): string {
  if (typeof raw !== "string") {
    throw new PgCanonInvariantError(
      code,
      `Expected canonical tstzrange string for ${label}, got ${typeof raw}`,
    );
  }
  if (raw === "empty") return raw;
  const m = TSTZRANGE_RE.exec(raw);
  if (m === null) {
    throw new PgCanonInvariantError(
      code,
      `Expected canonical tstzrange for ${label}, got ${JSON.stringify(raw)}`,
    );
  }
  const lowerBracket = m[1];
  const lower = m[2];
  const upper = m[3];
  const upperBracket = m[4];
  // PostgreSQL canonicalizes unbounded range ends to exclusive `(` / `)`.
  if (lower === undefined && lowerBracket !== "(") {
    throw new PgCanonInvariantError(
      code,
      `Unbounded lower tstzrange end must be exclusive '(' for ${label}, got ${JSON.stringify(raw)}`,
    );
  }
  if (upper === undefined && upperBracket !== ")") {
    throw new PgCanonInvariantError(
      code,
      `Unbounded upper tstzrange end must be exclusive ')' for ${label}, got ${JSON.stringify(raw)}`,
    );
  }
  if (lower !== undefined) assertCanonicalPgInstant(lower, `${label}.lower`);
  if (upper !== undefined) assertCanonicalPgInstant(upper, `${label}.upper`);
  if (lower !== undefined && upper !== undefined) {
    if (lower > upper) {
      throw new PgCanonInvariantError(
        code,
        `Inverted tstzrange (lower > upper) rejected for ${label}: ${JSON.stringify(raw)}`,
      );
    }
    if (lower === upper && (lowerBracket !== "[" || upperBracket !== "]")) {
      throw new PgCanonInvariantError(
        code,
        `Non-canonical empty tstzrange (use "empty" instead of ${JSON.stringify(raw)}) rejected for ${label}`,
      );
    }
  }
  return raw;
}

export function formatPgArrayLiteral(
  items: readonly (string | number | boolean)[],
  delimiter: "," | ";" = ",",
): string {
  return `{${items.map((item) => `"${String(item).replaceAll("\\", "\\\\").replaceAll('"', '\\"')}"`).join(delimiter)}}`;
}

/**
 * Resolves the PostgreSQL `pg_type.typdelim` array element delimiter for a
 * scalar codec (`";"` for `box` or codecs explicitly declaring `arrayDelimiter: ";"`,
 * otherwise `","`).
 */
export function resolveCodecArrayDelimiter(codec: AnyPgCodec): "," | ";" {
  if (codec.arrayDelimiter === ";" || codec.arrayDelimiter === ",") {
    return codec.arrayDelimiter;
  }
  const normalizedBase = codec.pgType.toLowerCase().replace(/^pg_catalog\./, "");
  return normalizedBase === "box" ? ";" : ",";
}

// Only recognized built-in scalar codecs whose wire JSON representation matches
// `pg_catalog.to_json(col)` identically may take the direct `to_json` fast path.
// Custom codecs (e.g. overriding `sqlExpr`/`sqlJsonExpr`) always run element-wise SQL.
function isBuiltinToJsonSafeCodec(codec: object): boolean {
  return (
    codec === textCodec ||
    codec === uuidCodec ||
    codec === integerCodec ||
    codec === smallintCodec ||
    codec === booleanCodec ||
    codec === doublePrecisionCodec ||
    codec === dateCodec
  );
}

interface InternalArrayCodecOptions {
  readonly decodeCode: string;
  readonly jsonCode: string;
  readonly wireCode: string;
  readonly validateItem?: (item: string, code: string, label: string) => string;
}

export function assertDenseArray(
  value: unknown,
  notArrayCode: string,
  sparseCode: string,
  label: string,
): readonly unknown[] {
  if (!Array.isArray(value)) {
    throw new PgCanonInvariantError(
      notArrayCode,
      `Expected array for ${label}, got ${typeof value}`,
    );
  }
  for (let idx = 0; idx < value.length; idx += 1) {
    if (!Object.hasOwn(value, idx)) {
      throw new PgCanonInvariantError(
        sparseCode,
        `Sparse array hole at ${label}[${idx}] is forbidden`,
      );
    }
  }
  return value;
}

const MULTIDIM_JSON_SENTINEL_KEY = "__pgcanon_multidim_array__";
const NON_DEFAULT_BOUNDS_JSON_SENTINEL_KEY = "__pgcanon_non_default_array_bounds__";
const NULL_ELEMENT_JSON_SENTINEL_KEY = "__pgcanon_null_array_element__";

function createArrayCodec<TItem, TItemWire>(
  itemCodec: PgCodec<TItem, TItemWire>,
  opts?: InternalArrayCodecOptions,
): PgCodec<readonly TItem[], readonly TItemWire[]> {
  assertValidCodec(itemCodec, "codecs.array(itemCodec)");
  if (itemCodec.pgType.endsWith("[]")) {
    throw new PgCanonInvariantError(
      "PGCANON_NESTED_ARRAY_CODEC",
      `codecs.array() supports 1D scalar codecs only; got array codec "${itemCodec.pgType}"`,
    );
  }
  const pgType = assertPgTypeName(`${itemCodec.pgType}[]`, `codecs.array(${itemCodec.name})`);
  const decodeCode = opts?.decodeCode ?? "PGCANON_INVALID_ARRAY";
  const jsonCode = opts?.jsonCode ?? "PGCANON_JSON_ARRAY";
  const wireCode = opts?.wireCode ?? "PGCANON_WIRE_ARRAY";
  const validateItem = opts?.validateItem;
  const itemIsJson = itemCodec.pgType === "jsonb" || itemCodec.pgType === "json";
  const itemIsCustom = CUSTOM_CODECS.has(itemCodec);
  const rejectNestedJsArray = !itemIsJson && !itemIsCustom;
  const useDirectToJson = !itemIsJson && isBuiltinToJsonSafeCodec(itemCodec);

  const arrayJsonSql = (c: string): string => {
    const dimAndBoundGuard = `WHEN (${c}) IS NULL THEN NULL WHEN pg_catalog.array_ndims(${c}) > 1 THEN '{"${MULTIDIM_JSON_SENTINEL_KEY}":true}'::json WHEN pg_catalog.array_lower(${c}, 1) IS NOT NULL AND pg_catalog.array_lower(${c}, 1) <> 1 THEN '{"${NON_DEFAULT_BOUNDS_JSON_SENTINEL_KEY}":true}'::json`;
    if (useDirectToJson) {
      return `(CASE ${dimAndBoundGuard} ELSE pg_catalog.to_json(${c}) END)`;
    }
    const nullElemBranch = itemIsJson
      ? ` WHEN EXISTS (SELECT 1 FROM pg_catalog.unnest(${c}) AS __pgc_null_chk WHERE __pgc_null_chk IS NULL) THEN '{"${NULL_ELEMENT_JSON_SENTINEL_KEY}":true}'::json`
      : "";
    return `(CASE ${dimAndBoundGuard}${nullElemBranch} ELSE COALESCE((SELECT pg_catalog.json_agg(${itemCodec.sqlJsonExpr("__pgc_el")} ORDER BY __pgc_ord) FROM pg_catalog.unnest(${c}) WITH ORDINALITY AS __pgc_arr(__pgc_el, __pgc_ord)), '[]'::json) END)`;
  };

  const decodeElements = (arr: unknown, label: string, code: string): readonly TItem[] => {
    if (typeof arr === "object" && arr !== null && !Array.isArray(arr)) {
      const sentinel = arr as Record<string, unknown>;
      if (sentinel[MULTIDIM_JSON_SENTINEL_KEY] === true) {
        throw new PgCanonInvariantError(
          "PGCANON_MULTIDIM_ARRAY",
          `Nested multi-dimensional array rejected for ${label}`,
        );
      }
      if (sentinel[NON_DEFAULT_BOUNDS_JSON_SENTINEL_KEY] === true) {
        throw new PgCanonInvariantError(
          "PGCANON_NON_DEFAULT_ARRAY_BOUNDS",
          `Non-1-based PostgreSQL array lower bound rejected for ${label}; normalize to 1-based arrays before decoding`,
        );
      }
      if (sentinel[NULL_ELEMENT_JSON_SENTINEL_KEY] === true) {
        throw new PgCanonInvariantError(
          "PGCANON_NULL_ARRAY_ELEMENT",
          `SQL NULL array element rejected for ${label} (distinct from JSON null; declare nullable elements or omit SQL NULL entries)`,
        );
      }
    }
    const dense = assertDenseArray(arr, code, "PGCANON_JSON_SPARSE_ARRAY", label);
    return dense.map((item, idx) => {
      if (rejectNestedJsArray && Array.isArray(item)) {
        throw new PgCanonInvariantError(
          "PGCANON_MULTIDIM_ARRAY",
          `Nested multi-dimensional array rejected at ${label}[${idx}]`,
        );
      }
      if (validateItem !== undefined) {
        return validateItem(expectString(item, code, `${label}[${idx}]`), code, label) as TItem;
      }
      return itemCodec.decodeJson(item);
    });
  };

  const encodeElements = (arr: unknown, label: string): readonly (string | number | boolean)[] => {
    const dense = assertDenseArray(arr, decodeCode, "PGCANON_OUTPUT_SPARSE_ARRAY", label);
    return dense.map((item, idx) => {
      if (rejectNestedJsArray && Array.isArray(item)) {
        throw new PgCanonInvariantError(
          "PGCANON_MULTIDIM_ARRAY",
          `Nested multi-dimensional array rejected at ${label}[${idx}]`,
        );
      }
      if (validateItem !== undefined) {
        return validateItem(expectString(item, decodeCode, `${label}[${idx}]`), decodeCode, label);
      }
      return itemCodec.encode(item as TItem);
    });
  };

  const toWireElements = (arr: unknown, label: string): readonly TItemWire[] => {
    const dense = assertDenseArray(arr, decodeCode, "PGCANON_OUTPUT_SPARSE_ARRAY", label);
    return dense.map((item, idx) => {
      if (rejectNestedJsArray && Array.isArray(item)) {
        throw new PgCanonInvariantError(
          "PGCANON_MULTIDIM_ARRAY",
          `Nested multi-dimensional array rejected at ${label}[${idx}]`,
        );
      }
      if (validateItem !== undefined) {
        return validateItem(
          expectString(item, decodeCode, `${label}[${idx}]`),
          decodeCode,
          label,
        ) as TItemWire;
      }
      return itemCodec.toWire(item as TItem);
    });
  };

  const fromWireElements = (arr: unknown, label: string): readonly TItem[] => {
    const dense = assertDenseArray(arr, wireCode, "PGCANON_WIRE_SPARSE_ARRAY", label);
    return dense.map((item, idx) => {
      if (rejectNestedJsArray && Array.isArray(item)) {
        throw new PgCanonInvariantError(
          "PGCANON_MULTIDIM_ARRAY",
          `Nested multi-dimensional array rejected at ${label}[${idx}]`,
        );
      }
      if (validateItem !== undefined) {
        return validateItem(
          expectString(item, wireCode, `${label}[${idx}]`),
          wireCode,
          label,
        ) as TItem;
      }
      return itemCodec.fromWire(item);
    });
  };

  const normalizedElemBase = itemCodec.pgType.toLowerCase().replace(/^pg_catalog\./, "");
  const arrayDelim: "," | ";" =
    itemCodec.arrayDelimiter ?? (normalizedElemBase === "box" ? ";" : ",");

  return registerCodec<readonly TItem[], readonly TItemWire[]>({
    name: pgType,
    pgType,
    sqlExpr: (c) => `${arrayJsonSql(c)}::text`,
    sqlJsonExpr: (c) => arrayJsonSql(c),
    decode: (raw) => decodeElements(JSON.parse(raw), pgType, decodeCode),
    decodeJson: (raw) => decodeElements(raw, pgType, jsonCode),
    encode: (v) => formatPgArrayLiteral(encodeElements(v, pgType), arrayDelim),
    toWire: (v) => toWireElements(v, pgType),
    fromWire: (w) => fromWireElements(w, `wire.${pgType}`),
  });
}

function publicArrayCodec<TItem, TItemWire>(
  itemCodec: PgCodec<TItem, TItemWire>,
): PgCodec<readonly TItem[], readonly TItemWire[]> {
  assertValidCodec(itemCodec, "codecs.array(itemCodec)");
  if ((itemCodec as AnyPgCodec) === textCodec) {
    return textArrayCodec as unknown as PgCodec<readonly TItem[], readonly TItemWire[]>;
  }
  if ((itemCodec as AnyPgCodec) === uuidCodec) {
    return uuidArrayCodec as unknown as PgCodec<readonly TItem[], readonly TItemWire[]>;
  }
  return createArrayCodec(itemCodec);
}

const dateCodec = registerCodec<string, string>({
  name: "date",
  pgType: "date",
  sqlExpr: (c) => `${c}::text`,
  sqlJsonExpr: (c) => `${c}::text`,
  decode: (raw) => assertIsoDate(raw, "PGCANON_INVALID_DATE", "date"),
  decodeJson: (raw) =>
    assertIsoDate(expectString(raw, "PGCANON_JSON_DATE", "date"), "PGCANON_JSON_DATE", "date"),
  encode: (v) => assertIsoDate(v, "PGCANON_INVALID_DATE", "date"),
  toWire: (v) => assertIsoDate(v, "PGCANON_INVALID_DATE", "date"),
  fromWire: (w) =>
    assertIsoDate(
      expectString(w, "PGCANON_WIRE_DATE", "wire.date"),
      "PGCANON_WIRE_DATE",
      "wire.date",
    ),
});

const byteaCodec = registerCodec<string, string>({
  name: "bytea",
  pgType: "bytea",
  sqlExpr: (c) => `('\\x' || pg_catalog.encode(${c}, 'hex'))`,
  sqlJsonExpr: (c) => `('\\x' || pg_catalog.encode(${c}, 'hex'))`,
  decode: (raw) => assertByteaHex(raw, "PGCANON_INVALID_BYTEA", "bytea"),
  decodeJson: (raw) =>
    assertByteaHex(expectString(raw, "PGCANON_JSON_BYTEA", "bytea"), "PGCANON_JSON_BYTEA", "bytea"),
  encode: (v) => assertByteaHex(v, "PGCANON_INVALID_BYTEA", "bytea"),
  toWire: (v) => assertByteaHex(v, "PGCANON_INVALID_BYTEA", "bytea"),
  fromWire: (w) =>
    assertByteaHex(
      expectString(w, "PGCANON_WIRE_BYTEA", "wire.bytea"),
      "PGCANON_WIRE_BYTEA",
      "wire.bytea",
    ),
});

const intervalCodec = registerCodec<string, string>({
  name: "interval",
  pgType: "interval",
  sqlExpr: (c) => `${c}::text`,
  sqlJsonExpr: (c) => `${c}::text`,
  decode: (raw) => assertIsoInterval(raw, "PGCANON_INVALID_INTERVAL", "interval"),
  decodeJson: (raw) =>
    assertIsoInterval(
      expectString(raw, "PGCANON_JSON_INTERVAL", "interval"),
      "PGCANON_JSON_INTERVAL",
      "interval",
    ),
  encode: (v) => assertIsoInterval(v, "PGCANON_INVALID_INTERVAL", "interval"),
  toWire: (v) => assertIsoInterval(v, "PGCANON_INVALID_INTERVAL", "interval"),
  fromWire: (w) =>
    assertIsoInterval(
      expectString(w, "PGCANON_WIRE_INTERVAL", "wire.interval"),
      "PGCANON_WIRE_INTERVAL",
      "wire.interval",
    ),
});

const textArrayCodec = createArrayCodec<string, string>(textCodec, {
  decodeCode: "PGCANON_INVALID_TEXT_ARRAY",
  jsonCode: "PGCANON_JSON_TEXT_ARRAY",
  wireCode: "PGCANON_WIRE_TEXT_ARRAY",
  validateItem: (s, code, label) => assertWellFormedPgText(s, code, label),
});

const uuidArrayCodec = createArrayCodec<string, string>(uuidCodec, {
  decodeCode: "PGCANON_INVALID_UUID_ARRAY",
  jsonCode: "PGCANON_JSON_UUID_ARRAY",
  wireCode: "PGCANON_WIRE_UUID_ARRAY",
  validateItem: (s, code, label) => assertUuidString(s, code, label),
});

const tstzrangeCodec = registerCodec<string, string>({
  name: "tstzrange",
  pgType: "tstzrange",
  sqlExpr: (c) =>
    `CASE WHEN (${c}) IS NULL THEN NULL WHEN pg_catalog.isempty(${c}) THEN 'empty' ELSE (CASE WHEN pg_catalog.lower_inc(${c}) THEN '[' ELSE '(' END) || COALESCE(app.canonical_instant(pg_catalog.lower(${c})), '') || ',' || COALESCE(app.canonical_instant(pg_catalog.upper(${c})), '') || (CASE WHEN pg_catalog.upper_inc(${c}) THEN ']' ELSE ')' END) END`,
  sqlJsonExpr: (c) =>
    `CASE WHEN (${c}) IS NULL THEN NULL WHEN pg_catalog.isempty(${c}) THEN 'empty' ELSE (CASE WHEN pg_catalog.lower_inc(${c}) THEN '[' ELSE '(' END) || COALESCE(app.canonical_instant(pg_catalog.lower(${c})), '') || ',' || COALESCE(app.canonical_instant(pg_catalog.upper(${c})), '') || (CASE WHEN pg_catalog.upper_inc(${c}) THEN ']' ELSE ')' END) END`,
  decode: (raw) => assertTstzRange(raw, "PGCANON_INVALID_TSTZRANGE", "tstzrange"),
  decodeJson: (raw) =>
    assertTstzRange(
      expectString(raw, "PGCANON_JSON_TSTZRANGE", "tstzrange"),
      "PGCANON_JSON_TSTZRANGE",
      "tstzrange",
    ),
  encode: (v) => assertTstzRange(v, "PGCANON_INVALID_TSTZRANGE", "tstzrange"),
  toWire: (v) => assertTstzRange(v, "PGCANON_INVALID_TSTZRANGE", "tstzrange"),
  fromWire: (w) =>
    assertTstzRange(
      expectString(w, "PGCANON_WIRE_TSTZRANGE", "wire.tstzrange"),
      "PGCANON_WIRE_TSTZRANGE",
      "wire.tstzrange",
    ),
});

function createPgEnumCodec<const TValues extends readonly [string, ...string[]]>(
  pgType: string,
  allowed: TValues,
): PgCodec<TValues[number], TValues[number]> {
  const safeType = assertPgTypeName(pgType, "codecs.pgEnum.pgType");
  if (!Array.isArray(allowed) || allowed.length === 0) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_CODEC",
      `codecs.pgEnum("${safeType}") requires a non-empty values array`,
    );
  }
  for (const label of allowed) {
    assertWellFormedPgText(label, "PGCANON_INVALID_CODEC", `codecs.pgEnum("${safeType}") label`);
  }
  const allowedSet = new Set<string>(allowed);
  const check = (raw: string, code: string): TValues[number] => {
    if (typeof raw !== "string" || !allowedSet.has(raw)) {
      throw new PgCanonInvariantError(
        code,
        `Value ${JSON.stringify(raw)} is not in pgEnum ${safeType} [${allowed.join(", ")}]`,
      );
    }
    return raw as TValues[number];
  };
  return registerCodec<TValues[number], TValues[number]>({
    name: "enum",
    pgType: safeType,
    sqlExpr: (c) => `${c}::text`,
    sqlJsonExpr: (c) => `${c}::text`,
    decode: (raw) => check(raw, "PGCANON_INVALID_ENUM"),
    decodeJson: (raw) =>
      check(expectString(raw, "PGCANON_JSON_ENUM", safeType), "PGCANON_INVALID_ENUM"),
    encode: (v) => check(v, "PGCANON_INVALID_ENUM"),
    toWire: (v) => check(v, "PGCANON_INVALID_ENUM"),
    fromWire: (w) =>
      check(expectString(w, "PGCANON_WIRE_ENUM", `wire.${safeType}`), "PGCANON_WIRE_ENUM"),
  });
}

function createTextEnumCodec<const TValues extends readonly [string, ...string[]]>(
  allowed: TValues,
): PgCodec<TValues[number], TValues[number]> {
  if (!Array.isArray(allowed) || allowed.length === 0) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_CODEC",
      "codecs.textEnum() requires a non-empty values array",
    );
  }
  for (const label of allowed) {
    assertWellFormedPgText(label, "PGCANON_INVALID_CODEC", "codecs.textEnum label");
  }
  const allowedSet = new Set<string>(allowed);
  const check = (raw: string, code: string): TValues[number] => {
    if (typeof raw !== "string" || !allowedSet.has(raw)) {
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
    const dense = assertDenseArray(
      arr,
      "PGCANON_INVALID_JSON_ARRAY",
      "PGCANON_JSON_SPARSE_ARRAY",
      label,
    );
    return dense.map((item) => itemCodec.fromWire(item));
  };
  const mapToWire = (items: unknown): readonly TItemWire[] => {
    const dense = assertDenseArray(
      items,
      "PGCANON_INVALID_JSON_ARRAY",
      "PGCANON_OUTPUT_SPARSE_ARRAY",
      "jsonArray",
    );
    return dense.map((item) => itemCodec.toWire(item as TItem));
  };
  return registerCodec<readonly TItem[], readonly TItemWire[]>({
    name: "jsonb",
    pgType: "jsonb",
    sqlExpr: (c) => `${c}::text`,
    sqlJsonExpr: (c) => c,
    decode: (raw) => decodeElements(JSON.parse(raw), "jsonArray"),
    decodeJson: (raw) => decodeElements(raw, "jsonArray"),
    encode: (items) => JSON.stringify(mapToWire(items)),
    toWire: (items) => mapToWire(items),
    fromWire: (wire) => {
      const dense = assertDenseArray(
        wire,
        "PGCANON_WIRE_JSON_ARRAY",
        "PGCANON_WIRE_SPARSE_ARRAY",
        "wire.jsonArray",
      );
      return dense.map((item) => itemCodec.fromWire(item));
    },
  });
}

export const codecs = {
  uuid: uuidCodec,
  text: textCodec,
  integer: integerCodec,
  smallint: smallintCodec,
  bigint: bigintCodec,
  doublePrecision: doublePrecisionCodec,
  boolean: booleanCodec,
  timestamptz: timestamptzCodec,
  date: dateCodec,
  bytea: byteaCodec,
  interval: intervalCodec,
  textArray: textArrayCodec,
  uuidArray: uuidArrayCodec,
  array: publicArrayCodec,
  tstzrange: tstzrangeCodec,
  numeric: numericCodec,
  jsonb: jsonbCodec,
  xid8: xid8Codec,
  tsvector: tsvectorCodec,
  countNumber: countNumberCodec,
  textEnum: createTextEnumCodec,
  pgEnum: createPgEnumCodec,
  jsonArray: createJsonArrayCodec,
} as const;
