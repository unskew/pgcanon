/**
 * Core invariant: Pure, I/O-free canonical JSON serialization and lossless codec
 * primitives (`bigint`, canonical microsecond `PgInstant`). Zero `pg` or crypto
 * imports; rejects non-finite numbers and `undefined` in arrays fail-closed.
 */

import { PgCanonInvariantError } from "./errors.js";
import type { PgInstant } from "./types.js";

export const CANONICAL_FINGERPRINT_VERSION = 1;

const CANONICAL_INSTANT_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/;
const PG_BIGINT_RE = /^-?\d+$/;

export function assertCanonicalPgInstant(value: string, label = "PgInstant"): PgInstant {
  if (!CANONICAL_INSTANT_RE.test(value)) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_INSTANT",
      `Expected canonical ${label} (YYYY-MM-DDTHH:MM:SS.ffffffZ), got ${JSON.stringify(value)}`,
    );
  }
  return value;
}

export function parsePgBigInt(raw: string, label = "bigint"): bigint {
  if (!PG_BIGINT_RE.test(raw)) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_BIGINT",
      `Expected base-10 integer string for ${label}, got ${JSON.stringify(raw)}`,
    );
  }
  return BigInt(raw);
}

/** Reserved tag for `bigint` values; user objects may never carry this key. */
const BIGINT_TAG = "$pgcanon_bigint";

/** Compares strings by Unicode code point (not UTF-16 code unit, as `Array#sort` does). */
export function compareCodePoints(a: string, b: string): number {
  const ai = a[Symbol.iterator]();
  const bi = b[Symbol.iterator]();
  for (;;) {
    const an = ai.next();
    const bn = bi.next();
    if (an.done === true) return bn.done === true ? 0 : -1;
    if (bn.done === true) return 1;
    const ac = an.value.codePointAt(0) ?? 0;
    const bc = bn.value.codePointAt(0) ?? 0;
    if (ac !== bc) return ac - bc;
  }
}

function isPlainObject(value: object): boolean {
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Deterministic canonical JSON stringification for command fingerprinting:
 * - Object keys sorted by Unicode code point order (omitting `undefined` properties).
 * - `bigint` tagged explicitly as `{"$pgcanon_bigint":"..."}` so `1n` != `"1"`; user
 *   objects containing the reserved `$pgcanon_bigint` key are rejected (no collisions).
 * - Only plain objects (`Object.prototype` / `null` prototype) and arrays are accepted:
 *   `Date`, `Map`, `Set`, `RegExp`, typed arrays, boxed primitives and class instances
 *   are rejected instead of silently collapsing to `{}`.
 * - Rejects `undefined` inside arrays, sparse arrays, `NaN`/`±Infinity`, symbols, functions.
 */
export function canonicalJsonStringify(value: unknown, path = "$"): string {
  if (value === null) {
    return "null";
  }
  switch (typeof value) {
    case "boolean":
      return value ? "true" : "false";
    case "string":
      return JSON.stringify(value);
    case "number":
      if (!Number.isFinite(value)) {
        throw new PgCanonInvariantError(
          "PGCANON_NON_FINITE_NUMBER",
          `Non-finite number at ${path} is forbidden in canonical JSON`,
        );
      }
      return Object.is(value, -0) ? "0" : JSON.stringify(value);
    case "bigint":
      return `{${JSON.stringify(BIGINT_TAG)}:${JSON.stringify(value.toString())}}`;
    case "undefined":
      throw new PgCanonInvariantError(
        "PGCANON_UNDEFINED_CANONICAL_JSON",
        `Undefined value at ${path} is forbidden in canonical JSON`,
      );
    case "object": {
      if (Array.isArray(value)) {
        if (Object.getPrototypeOf(value) !== Array.prototype) {
          throw new PgCanonInvariantError(
            "PGCANON_NON_PLAIN_CANONICAL_JSON",
            `Array subclass at ${path} is forbidden in canonical JSON`,
          );
        }
        const items: string[] = [];
        for (let idx = 0; idx < value.length; idx += 1) {
          if (!Object.hasOwn(value, idx)) {
            throw new PgCanonInvariantError(
              "PGCANON_UNDEFINED_CANONICAL_JSON",
              `Sparse array hole at ${path}[${idx}] is forbidden in canonical JSON`,
            );
          }
          items.push(canonicalJsonStringify(value[idx], `${path}[${idx}]`));
        }
        return `[${items.join(",")}]`;
      }
      if (!isPlainObject(value)) {
        const ctorName = (value as { readonly constructor?: { readonly name?: unknown } })
          .constructor?.name;
        throw new PgCanonInvariantError(
          "PGCANON_NON_PLAIN_CANONICAL_JSON",
          `Non-plain object (${typeof ctorName === "string" ? ctorName : "unknown prototype"}) at ${path} is forbidden in canonical JSON; encode it explicitly (e.g. Date -> canonical PgInstant string)`,
        );
      }
      if (Object.getOwnPropertySymbols(value).length > 0) {
        throw new PgCanonInvariantError(
          "PGCANON_UNSUPPORTED_CANONICAL_TYPE",
          `Symbol-keyed property at ${path} is forbidden in canonical JSON`,
        );
      }
      const record = value as Record<string, unknown>;
      if (Object.hasOwn(record, BIGINT_TAG)) {
        throw new PgCanonInvariantError(
          "PGCANON_RESERVED_CANONICAL_KEY",
          `Object at ${path} uses reserved key "${BIGINT_TAG}" (would collide with the bigint tag)`,
        );
      }
      const keys = Object.keys(record).sort(compareCodePoints);
      const parts: string[] = [];
      for (const key of keys) {
        const prop = record[key];
        if (prop === undefined) {
          continue;
        }
        parts.push(`${JSON.stringify(key)}:${canonicalJsonStringify(prop, `${path}.${key}`)}`);
      }
      return `{${parts.join(",")}}`;
    }
    default:
      throw new PgCanonInvariantError(
        "PGCANON_UNSUPPORTED_CANONICAL_TYPE",
        `Unsupported value type "${typeof value}" at ${path}`,
      );
  }
}
