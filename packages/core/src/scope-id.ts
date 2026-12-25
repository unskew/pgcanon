/**
 * Core invariant: Pure, zero-I/O design-spike specification & canonicalizer for
 * non-UUID scope identity IDs (`uuid` default, `text`, `bigint`) per ADR-008.
 *
 * This module does NOT alter `asTenant`, `asUser`, `asActor`, `asSystem`, or
 * any runtime SQL behavior in `0.2.x` (`uuid` remains the default everywhere).
 * Zero `pg`, crypto, or filesystem imports.
 */

import { PgCanonInvariantError } from "./errors.js";
import { canonicalizeIdentityArg } from "./scopes.js";
import { UTF8 } from "./sql-ident.js";

/** Supported PostgreSQL column types for `tenant`, `user`, and `actor` scope identity IDs. */
export type ScopeIdKind = "uuid" | "text" | "bigint";

/** Default maximum UTF-8 byte length for `text` scope IDs (keeps GUC and composite index keys compact). */
export const DEFAULT_MAX_TEXT_SCOPE_ID_BYTES = 128;

/**
 * Hard ceiling for `text` scope ID UTF-8 byte length so composite unique indexes
 * such as `command_receipts (tenant_id, scope_kind, principal_key, operation, idempotency_key)`
 * remain safely below PostgreSQL's ~2,704-byte B-tree tuple limit on 8 KiB pages.
 */
export const MAX_ALLOWED_TEXT_SCOPE_ID_BYTES = 1024;

/** Minimum signed 64-bit PostgreSQL `bigint` (`int8`) value. */
export const PG_INT8_MIN = -9223372036854775808n;

/** Maximum signed 64-bit PostgreSQL `bigint` (`int8`) value. */
export const PG_INT8_MAX = 9223372036854775807n;

export interface TextScopeIdOptions {
  /** Maximum UTF-8 byte length (integer in `1..1024`; default `128`). */
  readonly maxLength?: number | undefined;
  /** Optional required non-empty prefix (e.g. `"usr_"`, `"org_"`, `"proj_"`). Values must include at least one byte after the prefix. */
  readonly prefix?: string | undefined;
  /** Optional stateless validation regex (flags `g` and `y` are rejected). */
  readonly pattern?: RegExp | undefined;
}

export interface BigintScopeIdOptions {
  /** Whether `0` and negative signed 64-bit values are accepted (default `true`, matching PG `int8`). Set `false` to require strictly positive IDs (`>= 1`). */
  readonly allowZeroOrNegative?: boolean | undefined;
}

export type ScopeIdSpec =
  | { readonly kind: "uuid" }
  | ({ readonly kind: "text" } & TextScopeIdOptions)
  | ({ readonly kind: "bigint" } & BigintScopeIdOptions);

export type ScopeIdSpecInput = ScopeIdKind | ScopeIdSpec;

export interface ResolvedUuidScopeIdSpec {
  readonly kind: "uuid";
  readonly pgType: "uuid";
}

export interface ResolvedTextScopeIdSpec {
  readonly kind: "text";
  readonly pgType: "text";
  readonly maxLength: number;
  readonly prefix?: string | undefined;
  readonly pattern?: RegExp | undefined;
}

export interface ResolvedBigintScopeIdSpec {
  readonly kind: "bigint";
  readonly pgType: "bigint";
  readonly allowZeroOrNegative: boolean;
}

export type ResolvedScopeIdSpec =
  ResolvedUuidScopeIdSpec | ResolvedTextScopeIdSpec | ResolvedBigintScopeIdSpec;

export interface ScopeIdProfileInput {
  readonly tenant?: ScopeIdSpecInput | undefined;
  readonly user?: ScopeIdSpecInput | undefined;
  readonly actor?: ScopeIdSpecInput | undefined;
}

export interface ScopeIdProfile {
  readonly tenant: ResolvedScopeIdSpec;
  readonly user: ResolvedScopeIdSpec;
  readonly actor: ResolvedScopeIdSpec;
}

const CANONICAL_INT_RE = /^(?:0|-?[1-9]\d*)$/;
const ALLOWED_PROFILE_KEYS = new Set(["tenant", "user", "actor"]);
const ALLOWED_UUID_SPEC_KEYS = new Set(["kind"]);
const ALLOWED_TEXT_SPEC_KEYS = new Set(["kind", "maxLength", "prefix", "pattern"]);
const ALLOWED_BIGINT_SPEC_KEYS = new Set(["kind", "allowZeroOrNegative"]);
const RESOLVED_SPECS = new WeakSet<object>();

function assertAllowedSpecKeys(
  rec: Record<string, unknown>,
  allowed: ReadonlySet<string>,
  kind: string,
  label: string,
): void {
  for (const key of Object.keys(rec)) {
    if (!allowed.has(key)) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_SCOPE_ID_SPEC",
        `Unknown ${kind} ScopeIdSpec option ${JSON.stringify(key)} for "${label}"`,
      );
    }
  }
}

const UUID_SCOPE_ID_SPEC: ResolvedUuidScopeIdSpec = Object.freeze({
  kind: "uuid",
  pgType: "uuid",
});
RESOLVED_SPECS.add(UUID_SCOPE_ID_SPEC);

const DEFAULT_TEXT_SCOPE_ID_SPEC: ResolvedTextScopeIdSpec = Object.freeze({
  kind: "text",
  pgType: "text",
  maxLength: DEFAULT_MAX_TEXT_SCOPE_ID_BYTES,
});
RESOLVED_SPECS.add(DEFAULT_TEXT_SCOPE_ID_SPEC);

const DEFAULT_BIGINT_SCOPE_ID_SPEC: ResolvedBigintScopeIdSpec = Object.freeze({
  kind: "bigint",
  pgType: "bigint",
  allowZeroOrNegative: true,
});
RESOLVED_SPECS.add(DEFAULT_BIGINT_SCOPE_ID_SPEC);

/** Default profile matching `0.2.x` runtime behavior (`uuid` for all three scope axes). */
export const DEFAULT_SCOPE_ID_PROFILE: ScopeIdProfile = Object.freeze({
  tenant: UUID_SCOPE_ID_SPEC,
  user: UUID_SCOPE_ID_SPEC,
  actor: UUID_SCOPE_ID_SPEC,
});

function isPlainRecord(value: unknown): boolean {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function hasControlChar(value: string): boolean {
  for (const ch of value) {
    const cp = ch.codePointAt(0);
    if (cp !== undefined && (cp <= 0x1f || (cp >= 0x7f && cp <= 0x9f))) {
      return true;
    }
  }
  return false;
}

function assertWellFormedNoNul(value: unknown, field: string): string {
  if (typeof value !== "string") {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_SCOPE_ARG",
      `Scope argument "${field}" must be a string (got ${typeof value})`,
    );
  }
  if (!value.isWellFormed()) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_SCOPE_ARG",
      `Scope argument "${field}" contains an unpaired UTF-16 surrogate`,
    );
  }
  if (value.includes("\0")) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_SCOPE_ARG",
      `Scope argument "${field}" must not contain NUL (U+0000) bytes`,
    );
  }
  return value;
}

function resolveScopeIdSpec(input: ScopeIdSpecInput, label: string): ResolvedScopeIdSpec {
  if (typeof input === "string") {
    switch (input) {
      case "uuid":
        return UUID_SCOPE_ID_SPEC;
      case "text":
        return DEFAULT_TEXT_SCOPE_ID_SPEC;
      case "bigint":
        return DEFAULT_BIGINT_SCOPE_ID_SPEC;
      default:
        throw new PgCanonInvariantError(
          "PGCANON_INVALID_SCOPE_ID_SPEC",
          `Invalid ScopeIdKind for "${label}": ${JSON.stringify(input)} (expected "uuid", "text", or "bigint")`,
        );
    }
  }
  if (typeof input === "object" && input !== null && RESOLVED_SPECS.has(input)) {
    return input as ResolvedScopeIdSpec;
  }
  if (!isPlainRecord(input)) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_SCOPE_ID_SPEC",
      `ScopeIdSpec for "${label}" must be a ScopeIdKind string or plain spec object`,
    );
  }
  const rec = input as unknown as Record<string, unknown>;
  const kind: unknown = rec["kind"];
  switch (kind) {
    case "uuid":
      assertAllowedSpecKeys(rec, ALLOWED_UUID_SPEC_KEYS, "uuid", label);
      return UUID_SCOPE_ID_SPEC;
    case "text": {
      assertAllowedSpecKeys(rec, ALLOWED_TEXT_SPEC_KEYS, "text", label);
      const rawMax: unknown = rec["maxLength"];
      const maxLength = rawMax === undefined ? DEFAULT_MAX_TEXT_SCOPE_ID_BYTES : rawMax;
      if (
        typeof maxLength !== "number" ||
        !Number.isSafeInteger(maxLength) ||
        maxLength < 1 ||
        maxLength > MAX_ALLOWED_TEXT_SCOPE_ID_BYTES
      ) {
        throw new PgCanonInvariantError(
          "PGCANON_INVALID_SCOPE_ID_SPEC",
          `Text ScopeIdSpec "${label}".maxLength must be an integer in [1, ${MAX_ALLOWED_TEXT_SCOPE_ID_BYTES}], got ${String(maxLength)}`,
        );
      }
      const rawPrefix: unknown = rec["prefix"];
      let prefix: string | undefined;
      if (rawPrefix !== undefined) {
        if (
          typeof rawPrefix !== "string" ||
          rawPrefix.length === 0 ||
          !rawPrefix.isWellFormed() ||
          rawPrefix.trim() !== rawPrefix ||
          hasControlChar(rawPrefix)
        ) {
          throw new PgCanonInvariantError(
            "PGCANON_INVALID_SCOPE_ID_SPEC",
            `Text ScopeIdSpec "${label}".prefix must be a non-empty, well-formed string without surrounding whitespace or control characters`,
          );
        }
        const prefixBytes = UTF8.encode(rawPrefix).length;
        if (prefixBytes >= maxLength) {
          throw new PgCanonInvariantError(
            "PGCANON_INVALID_SCOPE_ID_SPEC",
            `Text ScopeIdSpec "${label}".prefix is ${prefixBytes} UTF-8 bytes, which leaves no room within maxLength=${maxLength}`,
          );
        }
        prefix = rawPrefix;
      }
      const rawPattern: unknown = rec["pattern"];
      let pattern: RegExp | undefined;
      if (rawPattern !== undefined) {
        if (!(rawPattern instanceof RegExp)) {
          throw new PgCanonInvariantError(
            "PGCANON_INVALID_SCOPE_ID_SPEC",
            `Text ScopeIdSpec "${label}".pattern must be a RegExp instance`,
          );
        }
        if (rawPattern.global || rawPattern.sticky) {
          throw new PgCanonInvariantError(
            "PGCANON_INVALID_SCOPE_ID_SPEC",
            `Text ScopeIdSpec "${label}".pattern must not use stateful flags "g" or "y" (${rawPattern.toString()})`,
          );
        }
        pattern = new RegExp(rawPattern.source, rawPattern.flags);
      }
      const resolved: ResolvedTextScopeIdSpec = Object.freeze({
        kind: "text",
        pgType: "text",
        maxLength,
        ...(prefix !== undefined ? { prefix } : {}),
        ...(pattern !== undefined ? { pattern } : {}),
      });
      RESOLVED_SPECS.add(resolved);
      return resolved;
    }
    case "bigint": {
      assertAllowedSpecKeys(rec, ALLOWED_BIGINT_SPEC_KEYS, "bigint", label);
      const rawAllow: unknown = rec["allowZeroOrNegative"];
      const allowZeroOrNegative = rawAllow === undefined ? true : rawAllow;
      if (typeof allowZeroOrNegative !== "boolean") {
        throw new PgCanonInvariantError(
          "PGCANON_INVALID_SCOPE_ID_SPEC",
          `Bigint ScopeIdSpec "${label}".allowZeroOrNegative must be a boolean, got ${typeof allowZeroOrNegative}`,
        );
      }
      const resolved: ResolvedBigintScopeIdSpec = Object.freeze({
        kind: "bigint",
        pgType: "bigint",
        allowZeroOrNegative,
      });
      RESOLVED_SPECS.add(resolved);
      return resolved;
    }
    default:
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_SCOPE_ID_SPEC",
        `Invalid ScopeIdSpec kind for "${label}": ${JSON.stringify(kind)} (expected "uuid", "text", or "bigint")`,
      );
  }
}

/**
 * Validates and freezes a `{ tenant, user, actor }` scope-ID profile, defaulting
 * omitted axes to `"uuid"`. Rejects unknown axis keys so typos such as
 * `{ tenantId: "text" }` fail closed instead of silently staying on `"uuid"`.
 */
export function defineScopeIdProfile(spec?: ScopeIdProfileInput): ScopeIdProfile {
  if (spec === undefined) {
    return DEFAULT_SCOPE_ID_PROFILE;
  }
  if (!isPlainRecord(spec)) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_SCOPE_ID_SPEC",
      "defineScopeIdProfile(spec) requires a plain object or undefined",
    );
  }
  for (const key of Object.keys(spec)) {
    if (!ALLOWED_PROFILE_KEYS.has(key)) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_SCOPE_ID_SPEC",
        `Unknown ScopeIdProfile axis ${JSON.stringify(key)} (expected "tenant", "user", or "actor")`,
      );
    }
  }
  if (spec.tenant === undefined && spec.user === undefined && spec.actor === undefined) {
    return DEFAULT_SCOPE_ID_PROFILE;
  }
  const tenant =
    spec.tenant === undefined ? UUID_SCOPE_ID_SPEC : resolveScopeIdSpec(spec.tenant, "tenant");
  const user = spec.user === undefined ? UUID_SCOPE_ID_SPEC : resolveScopeIdSpec(spec.user, "user");
  const actor =
    spec.actor === undefined ? UUID_SCOPE_ID_SPEC : resolveScopeIdSpec(spec.actor, "actor");
  return Object.freeze({ tenant, user, actor });
}

/**
 * Validates and canonicalizes a scope identity value against a `ScopeIdSpecInput`
 * without mutating or normalizing non-UUID text bytes:
 * - `"uuid"`: delegates directly to `canonicalizeIdentityArg`.
 * - `"text"`: rejects non-strings, empty strings, unpaired UTF-16 surrogates,
 *   leading/trailing whitespace, C0/DEL/C1 control characters (including `\0`),
 *   UTF-8 byte length above `maxLength`, missing `prefix` (or bare prefix with
 *   empty suffix), and `pattern` mismatches. Returns the exact input string.
 * - `"bigint"`: accepts `bigint` or canonical base-10 integer string (no
 *   leading zeros, `+`, `-0`, or whitespace), rejects JS `number` to prevent
 *   precision loss above `2^53 - 1`, enforces signed PG `int8` bounds, and
 *   optionally enforces `>= 1` when `allowZeroOrNegative: false`.
 */
export function canonicalizeScopeId(
  value: string | bigint,
  spec: ScopeIdSpecInput,
  field: string,
): string {
  const resolved = resolveScopeIdSpec(spec, field);
  switch (resolved.kind) {
    case "uuid": {
      if (typeof value !== "string") {
        throw new PgCanonInvariantError(
          "PGCANON_INVALID_SCOPE_ARG",
          `Scope argument "${field}" must be a valid PostgreSQL UUID string (got ${typeof value})`,
        );
      }
      return canonicalizeIdentityArg(value, field);
    }
    case "text": {
      const text = assertWellFormedNoNul(value, field);
      if (text.length === 0) {
        throw new PgCanonInvariantError(
          "PGCANON_INVALID_SCOPE_ARG",
          `Scope argument "${field}" must be a non-empty text ID (empty string collides with unset GUC NULL)`,
        );
      }
      if (text.trim() !== text) {
        throw new PgCanonInvariantError(
          "PGCANON_INVALID_SCOPE_ARG",
          `Scope argument "${field}" must not contain leading or trailing whitespace`,
        );
      }
      if (hasControlChar(text)) {
        throw new PgCanonInvariantError(
          "PGCANON_INVALID_SCOPE_ARG",
          `Scope argument "${field}" must not contain control characters`,
        );
      }
      const byteLen = UTF8.encode(text).length;
      if (byteLen > resolved.maxLength) {
        throw new PgCanonInvariantError(
          "PGCANON_INVALID_SCOPE_ARG",
          `Scope argument "${field}" is ${byteLen} UTF-8 bytes, exceeding maxLength=${resolved.maxLength}`,
        );
      }
      if (resolved.prefix !== undefined) {
        if (!text.startsWith(resolved.prefix) || text.length === resolved.prefix.length) {
          throw new PgCanonInvariantError(
            "PGCANON_INVALID_SCOPE_ARG",
            `Scope argument "${field}" must start with prefix ${JSON.stringify(resolved.prefix)} followed by a non-empty suffix`,
          );
        }
      }
      if (resolved.pattern !== undefined && !resolved.pattern.test(text)) {
        throw new PgCanonInvariantError(
          "PGCANON_INVALID_SCOPE_ARG",
          `Scope argument "${field}" does not match required pattern ${resolved.pattern.toString()}`,
        );
      }
      return text;
    }
    case "bigint": {
      let parsed: bigint;
      if (typeof value === "bigint") {
        parsed = value;
      } else if (typeof value === "string") {
        if (!CANONICAL_INT_RE.test(value)) {
          throw new PgCanonInvariantError(
            "PGCANON_INVALID_SCOPE_ARG",
            `Scope argument "${field}" must be a canonical base-10 integer string without leading zeros, sign prefix "+", or whitespace (got ${JSON.stringify(value)})`,
          );
        }
        parsed = BigInt(value);
      } else {
        throw new PgCanonInvariantError(
          "PGCANON_INVALID_SCOPE_ARG",
          `Scope argument "${field}" must be a bigint or canonical base-10 integer string (JS number rejected to match codecs.bigint; got ${typeof value})`,
        );
      }
      if (parsed < PG_INT8_MIN || parsed > PG_INT8_MAX) {
        throw new PgCanonInvariantError(
          "PGCANON_INVALID_SCOPE_ARG",
          `Scope argument "${field}" (${parsed.toString()}) is outside signed PostgreSQL bigint range [${PG_INT8_MIN.toString()}, ${PG_INT8_MAX.toString()}]`,
        );
      }
      if (!resolved.allowZeroOrNegative && parsed <= 0n) {
        throw new PgCanonInvariantError(
          "PGCANON_INVALID_SCOPE_ARG",
          `Scope argument "${field}" (${parsed.toString()}) must be a strictly positive bigint (>= 1)`,
        );
      }
      return parsed.toString();
    }
  }
}

/**
 * Encodes a single scope-proof or advisory-lock field as `<utf8ByteLen>:<value>`
 * (netstring-style prefix-free framing). Concatenating any fixed tuple of encoded
 * fields is strictly injective regardless of embedded delimiters such as `|`, `:`,
 * or newlines, and byte length ensures multibyte UTF-8 characters frame losslessly.
 *
 * Callers encoding nullable/optional fields MUST encode SQL `NULL` with a
 * distinct out-of-band tag (for example `-:` or a separate presence bit), because
 * `encodeScopeProofField("")` encodes the empty string as `"0:"`.
 */
export function encodeScopeProofField(value: string): string {
  const clean = assertWellFormedNoNul(value, "proofField");
  const byteLen = UTF8.encode(clean).length;
  return `${byteLen}:${clean}`;
}
