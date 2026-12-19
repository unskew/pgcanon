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

/**
 * Deterministic canonical JSON stringification for command fingerprinting:
 * - Object keys sorted by UTF-8 code point order (omitting `undefined` properties).
 * - `bigint` tagged explicitly as `{"$pgcanon_bigint":"..."}` so `1n` != `"1"`.
 * - Rejects `undefined` inside arrays, `NaN`/`±Infinity`, symbols, and functions.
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
      return `{"$pgcanon_bigint":${JSON.stringify(value.toString())}}`;
    case "undefined":
      throw new PgCanonInvariantError(
        "PGCANON_UNDEFINED_CANONICAL_JSON",
        `Undefined value at ${path} is forbidden in canonical JSON`,
      );
    case "object": {
      if (Array.isArray(value)) {
        const items = value.map((item, idx) => canonicalJsonStringify(item, `${path}[${idx}]`));
        return `[${items.join(",")}]`;
      }
      const record = value as Record<string, unknown>;
      const keys = Object.keys(record).sort();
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
