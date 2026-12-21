/**
 * Core invariant: Pure, I/O-free canonical JSON serialization and lossless codec
 * primitives (`bigint`, canonical microsecond `PgInstant`). Zero `pg` or crypto
 * imports; rejects non-finite numbers and `undefined` in arrays fail-closed.
 */

import { PgCanonInvariantError } from "./errors.js";
import type { PgInstant } from "./types.js";

export const CANONICAL_FINGERPRINT_VERSION = 1;

const CANONICAL_INSTANT_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})\.\d{6}Z$/;
const PG_BIGINT_RE = /^-?\d+$/;

/**
 * Pure Gregorian calendar date validation for years `0001`–`9999` (avoids JS
 * `Date.UTC` mapping years `0`–`99` into `1900`–`1999`).
 */
export function isValidGregorianDate(year: number, month: number, day: number): boolean {
  if (!Number.isInteger(year) || !Number.isInteger(month) || !Number.isInteger(day)) {
    return false;
  }
  if (year < 1 || year > 9999 || month < 1 || month > 12 || day < 1) {
    return false;
  }
  const isLeap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
  const maxDay =
    month === 2
      ? isLeap
        ? 29
        : 28
      : month === 4 || month === 6 || month === 9 || month === 11
        ? 30
        : 31;
  return day <= maxDay;
}

export function assertCanonicalPgInstant(value: string, label = "PgInstant"): PgInstant {
  if (typeof value !== "string") {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_INSTANT",
      `Expected canonical ${label} string (YYYY-MM-DDTHH:MM:SS.ffffffZ), got ${typeof value}`,
    );
  }
  const m = CANONICAL_INSTANT_RE.exec(value);
  if (m === null) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_INSTANT",
      `Expected canonical ${label} (YYYY-MM-DDTHH:MM:SS.ffffffZ), got ${JSON.stringify(value)}`,
    );
  }
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);
  if (
    !isValidGregorianDate(year, month, day) ||
    hour < 0 ||
    hour > 23 ||
    minute < 0 ||
    minute > 59 ||
    second < 0 ||
    second > 59
  ) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_INSTANT",
      `Invalid calendar/clock value for ${label}: ${JSON.stringify(value)}`,
    );
  }
  return value;
}

export function parsePgBigInt(raw: string, label = "bigint"): bigint {
  if (typeof raw !== "string" || !PG_BIGINT_RE.test(raw)) {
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
function canonicalJsonStringifyInner(
  value: unknown,
  path: string,
  ancestors: WeakSet<object>,
): string {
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
      if (ancestors.has(value)) {
        throw new PgCanonInvariantError(
          "PGCANON_CYCLIC_CANONICAL_JSON",
          `Cyclic reference at ${path} is forbidden in canonical JSON`,
        );
      }
      if (Array.isArray(value)) {
        if (Object.getPrototypeOf(value) !== Array.prototype) {
          throw new PgCanonInvariantError(
            "PGCANON_NON_PLAIN_CANONICAL_JSON",
            `Array subclass at ${path} is forbidden in canonical JSON`,
          );
        }
        if (Object.getOwnPropertySymbols(value).length > 0) {
          throw new PgCanonInvariantError(
            "PGCANON_UNSUPPORTED_CANONICAL_TYPE",
            `Symbol-keyed property on array at ${path} is forbidden in canonical JSON`,
          );
        }
        const len = value.length;
        const ownNames = Object.getOwnPropertyNames(value);
        for (const ownKey of ownNames) {
          if (ownKey === "length") continue;
          const idxNum = Number(ownKey);
          if (
            !Number.isInteger(idxNum) ||
            idxNum < 0 ||
            idxNum >= len ||
            String(idxNum) !== ownKey
          ) {
            throw new PgCanonInvariantError(
              "PGCANON_UNSUPPORTED_CANONICAL_TYPE",
              `Extra own property ${JSON.stringify(ownKey)} on array at ${path} is forbidden in canonical JSON`,
            );
          }
        }
        ancestors.add(value);
        try {
          const items: string[] = [];
          for (let idx = 0; idx < len; idx += 1) {
            const desc = Object.getOwnPropertyDescriptor(value, idx);
            if (desc === undefined) {
              throw new PgCanonInvariantError(
                "PGCANON_UNDEFINED_CANONICAL_JSON",
                `Sparse array hole at ${path}[${idx}] is forbidden in canonical JSON`,
              );
            }
            if (desc.get !== undefined || desc.set !== undefined || !("value" in desc)) {
              throw new PgCanonInvariantError(
                "PGCANON_UNSUPPORTED_CANONICAL_TYPE",
                `Accessor property at ${path}[${idx}] is forbidden in canonical JSON`,
              );
            }
            items.push(canonicalJsonStringifyInner(desc.value, `${path}[${idx}]`, ancestors));
          }
          return `[${items.join(",")}]`;
        } finally {
          ancestors.delete(value);
        }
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
      ancestors.add(value);
      try {
        const keys = Object.keys(record).sort(compareCodePoints);
        const parts: string[] = [];
        for (const key of keys) {
          const desc = Object.getOwnPropertyDescriptor(record, key);
          if (desc === undefined) continue;
          if (desc.get !== undefined || desc.set !== undefined || !("value" in desc)) {
            throw new PgCanonInvariantError(
              "PGCANON_UNSUPPORTED_CANONICAL_TYPE",
              `Accessor property "${key}" at ${path} is forbidden in canonical JSON`,
            );
          }
          const prop = desc.value;
          if (prop === undefined) {
            continue;
          }
          parts.push(
            `${JSON.stringify(key)}:${canonicalJsonStringifyInner(prop, `${path}.${key}`, ancestors)}`,
          );
        }
        return `{${parts.join(",")}}`;
      } finally {
        ancestors.delete(value);
      }
    }
    default:
      throw new PgCanonInvariantError(
        "PGCANON_UNSUPPORTED_CANONICAL_TYPE",
        `Unsupported value type "${typeof value}" at ${path}`,
      );
  }
}

export function canonicalJsonStringify(value: unknown, path = "$"): string {
  return canonicalJsonStringifyInner(value, path, new WeakSet<object>());
}
