/**
 * Core invariant: Pure, zero-I/O PostgreSQL 18+ additive column default,
 * storage/compression, heap tuple-width DP, identity-sequence safety, and
 * B-tree index tuple-width checks for compatible-mode catalog diffing.
 */

import { PG_IDENT_PART, tupleKey } from "./catalog-diff-helpers.js";
import {
  type CatalogColumnInfo,
  type CatalogIdentitySequenceInfo,
  type CatalogIndexInfo,
  qualifiedName,
} from "./catalog-types.js";

const PG_SINGLE_QUOTED_STR = `'(?:''|[^'])*'`;

const PG_TYPE_SUFFIX = `(?:\\(\\s*\\d+(?:\\s*,\\s*\\d+)?\\s*\\))?(?:\\s*\\[\\s*\\])*`;
const PG_BUILTIN_MULTIWORD_TYPE = `(?:character\\s+varying|double\\s+precision|timestamp(?:\\s*\\(\\s*\\d+\\s*\\))?\\s+with(?:out)?\\s+time\\s+zone|time(?:\\s*\\(\\s*\\d+\\s*\\))?\\s+with(?:out)?\\s+time\\s+zone|bit\\s+varying)`;
const PG_SINGLE_CAST_TYPE = `(?:${PG_BUILTIN_MULTIWORD_TYPE}|(?:${PG_IDENT_PART}\\.)?${PG_IDENT_PART})${PG_TYPE_SUFFIX}`;
const PG_BUILTIN_NUMERIC_CAST = `(?:pg_catalog\\.)?(?:smallint|integer|bigint|int2|int4|int8|numeric|decimal|real|float4|float8|double\\s+precision|oid)${PG_TYPE_SUFFIX}`;

const STRING_LITERAL_DEFAULT_RE = new RegExp(
  `^(${PG_SINGLE_QUOTED_STR})(?:\\s*::\\s*(${PG_SINGLE_CAST_TYPE}))?$`,
  "i",
);
const NUMERIC_LITERAL_DEFAULT_RE = new RegExp(
  `^(?:([-+]?(?:\\d+(?:\\.\\d*)?|\\.\\d+))|\\(\\s*([-+]?(?:\\d+(?:\\.\\d*)?|\\.\\d+))\\s*\\))(?:\\s*::\\s*(${PG_BUILTIN_NUMERIC_CAST}))?$`,
  "i",
);
const BOOL_LITERAL_DEFAULT_RE = /^(?:true|false)(?:\s*::\s*(?:pg_catalog\.)?bool(?:ean)?)?$/i;
const EMPTY_ARRAY_DEFAULT_RE = new RegExp(
  `^ARRAY\\s*\\[\\s*\\]\\s*::\\s*(${PG_SINGLE_CAST_TYPE})$`,
  "i",
);
const BUILTIN_TS_FN_DEFAULT_RE =
  /^(?:(?:pg_catalog\.)?(?:now|clock_timestamp|statement_timestamp|transaction_timestamp)\(\s*\)|(?:CURRENT_TIMESTAMP|LOCALTIMESTAMP)(?:\(\s*\d+\s*\))?)$/i;
const BUILTIN_DATE_FN_DEFAULT_RE = /^CURRENT_DATE$/i;
const BUILTIN_TIME_FN_DEFAULT_RE = /^(?:CURRENT_TIME|LOCALTIME)(?:\(\s*\d+\s*\))?$/i;
const BUILTIN_UUID_FN_DEFAULT_RE = /^(?:pg_catalog\.)?(?:gen_random_uuid|uuidv4|uuidv7)\(\s*\)$/i;

function normalizePgTypeForDefaultCheck(rawType: string): string {
  const collapsed = rawType
    .trim()
    .toLowerCase()
    .replace(/\s+/g, " ")
    .replace(/^pg_catalog\./, "")
    .replace(/\s*\(\s*/g, "(")
    .replace(/\s*,\s*/g, ",")
    .replace(/\s*\)/g, ")")
    .replace(/\)\s*\[/g, ")[")
    .replace(/\s*\[\s*\]/g, "[]");
  if (collapsed === "int2") return "smallint";
  if (collapsed === "int4" || collapsed === "int") return "integer";
  if (collapsed === "int8") return "bigint";
  if (collapsed === "float4") return "real";
  if (collapsed === "float8") return "double precision";
  if (collapsed === "bool") return "boolean";
  if (collapsed === "timestamptz") return "timestamp with time zone";
  const tzPrec = /^timestamptz\((\d+)\)$/.exec(collapsed);
  if (tzPrec !== null) return `timestamp(${tzPrec[1]}) with time zone`;
  if (collapsed === "timetz") return "time with time zone";
  const ttzPrec = /^timetz\((\d+)\)$/.exec(collapsed);
  if (ttzPrec !== null) return `time(${ttzPrec[1]}) with time zone`;
  if (collapsed === "varchar") return "character varying";
  if (collapsed.startsWith("varchar(")) return `character varying${collapsed.slice(7)}`;
  if (collapsed === "bpchar" || collapsed === "char") return "character";
  if (collapsed.startsWith("char(")) return `character${collapsed.slice(4)}`;
  if (collapsed.startsWith("decimal")) return `numeric${collapsed.slice(7)}`;
  return collapsed;
}

const PG_INT2_MIN = -32_768n;
const PG_INT2_MAX = 32_767n;
const PG_INT4_MIN = -2_147_483_648n;
const PG_INT4_MAX = 2_147_483_647n;
const PG_INT8_MIN = -9_223_372_036_854_775_808n;
const PG_INT8_MAX = 9_223_372_036_854_775_807n;
const PG_OID_MAX = 4_294_967_295n;
const PG_FLOAT4_MIN_NORMAL = 1.1754943508222875e-38;
const PG_FLOAT4_MAX = 3.4028234663852886e38;
const PG_FLOAT8_MIN_NORMAL = 2.2250738585072014e-308;
const PG_ZERO_NUM_LITERAL_RE = /^[+-]?(?:0+(?:\.0*)?|\.0+)$/;

function fitsNumericLiteralInType(literal: string, rawType: string): boolean {
  const norm = normalizePgTypeForDefaultCheck(rawType);
  const isExactInt = /^[+-]?\d+$/.test(literal);
  if (norm === "smallint") {
    if (!isExactInt) return false;
    const v = BigInt(literal);
    return v >= PG_INT2_MIN && v <= PG_INT2_MAX;
  }
  if (norm === "integer") {
    if (!isExactInt) return false;
    const v = BigInt(literal);
    return v >= PG_INT4_MIN && v <= PG_INT4_MAX;
  }
  if (norm === "bigint") {
    if (!isExactInt) return false;
    const v = BigInt(literal);
    return v >= PG_INT8_MIN && v <= PG_INT8_MAX;
  }
  if (norm === "oid") {
    if (!isExactInt) return false;
    const v = BigInt(literal);
    return v >= 0n && v <= PG_OID_MAX;
  }
  if (norm === "real") {
    if (PG_ZERO_NUM_LITERAL_RE.test(literal)) return true;
    const n = Number(literal);
    const abs = Math.abs(n);
    const f32 = Math.fround(n);
    return (
      Number.isFinite(n) &&
      abs >= PG_FLOAT4_MIN_NORMAL &&
      abs <= PG_FLOAT4_MAX &&
      f32 !== 0 &&
      Number.isFinite(f32)
    );
  }
  if (norm === "double precision") {
    if (PG_ZERO_NUM_LITERAL_RE.test(literal)) return true;
    const n = Number(literal);
    return Number.isFinite(n) && Math.abs(n) >= PG_FLOAT8_MIN_NORMAL;
  }
  if (norm === "numeric") {
    return /^[+-]?(?:\d+(?:\.\d*)?|\.\d+)$/.test(literal);
  }
  const numSpec = /^numeric\((\d+)(?:,(\d+))?\)$/.exec(norm);
  if (numSpec !== null) {
    const precision = Number.parseInt(numSpec[1] ?? "0", 10);
    const scale = Number.parseInt(numSpec[2] ?? "0", 10);
    if (!Number.isSafeInteger(precision) || !Number.isSafeInteger(scale) || scale > precision) {
      return false;
    }
    const unsigned = literal.replace(/^[+-]/, "");
    const [intRaw = "", fracRaw = ""] = unsigned.split(".");
    const intDigits = intRaw.replace(/^0+/, "");
    const fracDigits = fracRaw.replace(/0+$/, "");
    return intDigits.length <= precision - scale && fracDigits.length <= scale;
  }
  return false;
}

function stripBalancedOuterParens(raw: string): string {
  let s = raw.trim();
  while (s.startsWith("(") && s.endsWith(")")) {
    let depth = 0;
    let inQuote = false;
    let wrapsWhole = true;
    for (let i = 0; i < s.length; i += 1) {
      const ch = s[i];
      if (inQuote) {
        if (ch === "'") {
          if (s[i + 1] === "'") {
            i += 1;
          } else {
            inQuote = false;
          }
        }
        continue;
      }
      if (ch === "'") {
        inQuote = true;
      } else if (ch === "(") {
        depth += 1;
      } else if (ch === ")") {
        depth -= 1;
        if (depth === 0 && i < s.length - 1) {
          wrapsWhole = false;
          break;
        }
      }
    }
    if (!wrapsWhole || depth !== 0) break;
    s = s.slice(1, -1).trim();
  }
  return s;
}

export function isProvablyNonNullDefaultExpr(
  defaultExpr: string | null | undefined,
  targetPgType?: string,
): boolean {
  if (typeof defaultExpr !== "string" || defaultExpr.trim() === "") return false;
  const normalized = stripBalancedOuterParens(defaultExpr);
  const targetNorm =
    targetPgType !== undefined ? normalizePgTypeForDefaultCheck(targetPgType) : undefined;

  const numMatch = NUMERIC_LITERAL_DEFAULT_RE.exec(normalized);
  if (numMatch !== null) {
    const literal = numMatch[1] ?? numMatch[2];
    const castType = numMatch[3];
    if (literal === undefined) return false;
    if (castType !== undefined && !fitsNumericLiteralInType(literal, castType)) {
      return false;
    }
    if (targetNorm !== undefined && !fitsNumericLiteralInType(literal, targetNorm)) {
      return false;
    }
    return true;
  }

  const strMatch = STRING_LITERAL_DEFAULT_RE.exec(normalized);
  if (strMatch !== null) {
    const rawQuoted = strMatch[1] ?? "''";
    const strVal = rawQuoted.slice(1, -1).replaceAll("''", "'");
    const castType = strMatch[2];
    if (targetNorm === undefined) return true;
    const castNorm = castType !== undefined ? normalizePgTypeForDefaultCheck(castType) : undefined;
    const boundedStr = /^(?:character varying|character)\((\d+)\)$/.exec(targetNorm);
    if (boundedStr !== null) {
      const maxLen = Number.parseInt(boundedStr[1] ?? "0", 10);
      const codePoints = Array.from(strVal).length;
      if (codePoints > maxLen) return false;
      return (
        castNorm === undefined ||
        castNorm === targetNorm ||
        castNorm === "text" ||
        castNorm === "character varying" ||
        castNorm === "character" ||
        castNorm === "bpchar"
      );
    }
    if (targetNorm === "text" || targetNorm === "character varying") {
      return (
        castNorm === undefined ||
        castNorm === "text" ||
        castNorm === "character varying" ||
        castNorm === "character" ||
        castNorm === "bpchar"
      );
    }
    // PostgreSQL deparses negative numeric literals (e.g. `DEFAULT -3.14` on `double precision`
    // or `DEFAULT -5` on `smallint`) as quoted numeric casts (`'-3.14'::numeric`, `'-5'::integer`).
    // Validate both the cast type and target column type through exact numeric range/underflow bounds.
    if (
      castNorm !== undefined &&
      /^(?:smallint|integer|bigint|oid|real|double precision|numeric(?:\(\d+(?:,\d+)?\))?)$/.test(
        castNorm,
      ) &&
      /^[+-]?(?:\d+(?:\.\d*)?|\.\d+)$/.test(strVal)
    ) {
      return (
        fitsNumericLiteralInType(strVal, castNorm) && fitsNumericLiteralInType(strVal, targetNorm)
      );
    }
    // For non-string targets (uuid, date, timestamptz, jsonb, enums, etc.), require an explicit
    // matching cast so PG already proved the literal via target typinput at DDL time.
    return castNorm !== undefined && castNorm === targetNorm;
  }

  if (BOOL_LITERAL_DEFAULT_RE.test(normalized)) {
    return targetNorm === undefined || targetNorm === "boolean";
  }

  const arrMatch = EMPTY_ARRAY_DEFAULT_RE.exec(normalized);
  if (arrMatch !== null) {
    const castType = arrMatch[1];
    if (castType === undefined) return false;
    return targetNorm === undefined || normalizePgTypeForDefaultCheck(castType) === targetNorm;
  }

  if (BUILTIN_TS_FN_DEFAULT_RE.test(normalized)) {
    return (
      targetNorm === undefined || /^timestamp(?:\(\d+\))? with(?:out)? time zone$/.test(targetNorm)
    );
  }
  if (BUILTIN_DATE_FN_DEFAULT_RE.test(normalized)) {
    return (
      targetNorm === undefined ||
      targetNorm === "date" ||
      /^timestamp(?:\(\d+\))? with(?:out)? time zone$/.test(targetNorm)
    );
  }
  if (BUILTIN_TIME_FN_DEFAULT_RE.test(normalized)) {
    return targetNorm === undefined || /^time(?:\(\d+\))? with(?:out)? time zone$/.test(targetNorm);
  }
  if (BUILTIN_UUID_FN_DEFAULT_RE.test(normalized)) {
    return targetNorm === undefined || targetNorm === "uuid" || targetNorm === "text";
  }
  return false;
}

export function sameIdentitySequence(
  a: CatalogIdentitySequenceInfo | null | undefined,
  b: CatalogIdentitySequenceInfo | null | undefined,
): boolean {
  if (a === undefined || b === undefined) return true;
  if (a === null || b === null) return a === b;
  if (a.schema !== undefined && b.schema !== undefined && a.schema !== b.schema) return false;
  if (a.name !== undefined && b.name !== undefined && a.name !== b.name) return false;
  return (
    a.dataType === b.dataType &&
    a.start === b.start &&
    a.increment === b.increment &&
    a.minValue === b.minValue &&
    a.maxValue === b.maxValue &&
    a.cache === b.cache &&
    a.cycle === b.cycle &&
    a.persistence === b.persistence
  );
}

export function formatIdentitySequenceSummary(
  seq: CatalogIdentitySequenceInfo | null | undefined,
): string {
  if (seq === null || seq === undefined) return "null";
  const namePrefix =
    seq.schema !== undefined && seq.name !== undefined
      ? `name=${qualifiedName(seq.schema, seq.name)} `
      : seq.name !== undefined
        ? `name=${seq.name} `
        : "";
  const runtimeParts: string[] = [];
  if (seq.readable === false) {
    runtimeParts.push("readable=false");
  } else if (seq.lastValue !== undefined && seq.lastValue !== null) {
    runtimeParts.push(`last=${seq.lastValue}`);
    if (seq.isCalled !== undefined) {
      runtimeParts.push(`called=${seq.isCalled}`);
    }
  }
  const suffix = runtimeParts.length > 0 ? ` ${runtimeParts.join(" ")}` : "";
  return `${namePrefix}${seq.dataType} start=${seq.start} inc=${seq.increment} min=${seq.minValue} max=${seq.maxValue} cache=${seq.cache} cycle=${seq.cycle} persistence=${seq.persistence}${suffix}`;
}

const PROVABLY_NULL_DEFAULT_RE = new RegExp(`^NULL(?:\\s*::\\s*${PG_SINGLE_CAST_TYPE})?$`, "i");

export function isProvablyNullDefaultExpr(defaultExpr: string | null | undefined): boolean {
  if (typeof defaultExpr !== "string" || defaultExpr.trim() === "") return false;
  const normalized = stripBalancedOuterParens(defaultExpr);
  return PROVABLY_NULL_DEFAULT_RE.test(normalized);
}

export function formatColumnStorage(storage: "p" | "e" | "x" | "m"): string {
  switch (storage) {
    case "p":
      return "PLAIN";
    case "e":
      return "EXTERNAL";
    case "x":
      return "EXTENDED";
    case "m":
      return "MAIN";
  }
}

export function formatColumnCompression(compression: "" | "p" | "l"): string {
  switch (compression) {
    case "":
      return "DEFAULT";
    case "p":
      return "pglz";
    case "l":
      return "lz4";
  }
}

/**
 * Returns `true` when `liveStorage` supports at least the same TOAST/compression
 * write capacity as `refStorage` (`PLAIN` < `MAIN`/`EXTERNAL` < `EXTENDED`).
 */
export function isColumnStorageAtLeastAsPermissive(
  liveStorage: "p" | "e" | "x" | "m",
  refStorage: "p" | "e" | "x" | "m",
): boolean {
  if (liveStorage === refStorage) return true;
  if (refStorage === "p") return true;
  if (liveStorage === "x") return true;
  return false;
}

/**
 * Estimates the decoded UTF-8 byte length of a single-quoted SQL literal inside a
 * column `DEFAULT` expression, or `undefined` if not a quoted string literal.
 */
function measureQuotedDefaultBytes(defaultExpr: string | null | undefined): number | undefined {
  if (typeof defaultExpr !== "string") return undefined;
  const normalized = stripBalancedOuterParens(defaultExpr);
  const strMatch = STRING_LITERAL_DEFAULT_RE.exec(normalized);
  if (strMatch === null) return undefined;
  const rawLit = strMatch[1];
  if (rawLit === undefined || rawLit.length < 2) return undefined;
  const unescaped = rawLit.slice(1, -1).replaceAll("''", "'");
  return new TextEncoder().encode(unescaped).byteLength;
}

const MAX_INLINE_PLAIN_DEFAULT_BYTES = 64;
const MAX_UNKNOWN_STORAGE_DEFAULT_BYTES = 512;
const DEFAULT_PG_BLOCK_SIZE_BYTES = 8192;
/**
 * PostgreSQL `toast_tuple_find_biggest_attribute` (`src/backend/access/heap/heaptoast.c`)
 * only externalizes datums whose `VARSIZE_ANY(d) > MAXALIGN(TOAST_POINTER_SIZE)` (24 bytes
 * on 64-bit platforms). Any 19–24 byte varlena datum remains inline in the heap tuple.
 */
const PG_MAX_UNTOASTED_INLINE_BYTES = 24;
export const MAX_PG_TUPLE_COLUMNS = 1600;

export function resolveMaxPgHeapTupleBytes(blockSize: number | undefined): number {
  const bs =
    typeof blockSize === "number" && Number.isInteger(blockSize) && blockSize >= 1024
      ? blockSize
      : DEFAULT_PG_BLOCK_SIZE_BYTES;
  // PostgreSQL `MaxHeapTupleSize` (`src/include/access/htup_details.h`):
  // MAXALIGN_DOWN(BLCKSZ - MAXALIGN(SizeOfPageHeaderData + sizeof(ItemIdData)))
  return Math.floor((bs - 24 - 4) / 8) * 8;
}

function isPlainStringVarlenaType(col: CatalogColumnInfo): boolean {
  if (col.isDomain === true) return false;
  if (col.typeName !== undefined) {
    return (
      (col.typeSchema === undefined || col.typeSchema === "pg_catalog") &&
      (col.typeName === "text" || col.typeName === "varchar")
    );
  }
  const norm = normalizePgTypeForDefaultCheck(col.pgType);
  return norm === "text" || norm === "character varying" || /^character varying\(\d+\)$/.test(norm);
}

function extractFixedCharPaddingBytes(col: CatalogColumnInfo): number | undefined {
  if (col.typeName === "bpchar" && col.typeMod !== undefined && col.typeMod > 4) {
    return col.typeMod - 4;
  }
  if (col.typeName !== undefined && col.typeName !== "bpchar") {
    return undefined;
  }
  const norm = normalizePgTypeForDefaultCheck(col.pgType);
  const m = /^character\((\d+)\)$/.exec(norm);
  if (m !== null) {
    return Number.parseInt(m[1] ?? "0", 10);
  }
  return undefined;
}

function extractFixedBitPayloadBytes(col: CatalogColumnInfo): number | undefined {
  if (col.typeName === "bit" && col.typeMod !== undefined && col.typeMod > 0) {
    // PostgreSQL `VarBit` stores a 4-byte `bit_len` header + ceil(nbits / 8) bytes.
    return 4 + Math.ceil(col.typeMod / 8);
  }
  if (col.typeName !== undefined && col.typeName !== "bit") {
    return undefined;
  }
  const norm = normalizePgTypeForDefaultCheck(col.pgType);
  const m = /^bit\((\d+)\)$/.exec(norm);
  if (m !== null) {
    const nbits = Number.parseInt(m[1] ?? "0", 10);
    return nbits > 0 ? 4 + Math.ceil(nbits / 8) : undefined;
  }
  return undefined;
}

function extractVarcharMaxChars(col: CatalogColumnInfo): number | undefined {
  if (col.typeName === "varchar" && col.typeMod !== undefined && col.typeMod > 4) {
    return col.typeMod - 4;
  }
  if (col.typeName !== undefined && col.typeName !== "varchar") {
    return undefined;
  }
  const norm = normalizePgTypeForDefaultCheck(col.pgType);
  const m = /^character varying\((\d+)\)$/.exec(norm);
  if (m !== null) {
    return Number.parseInt(m[1] ?? "0", 10);
  }
  return undefined;
}

function varlenaInlineOffset(
  offset: number,
  payloadBytes: number,
  col?: CatalogColumnInfo,
): number {
  // PostgreSQL `INSERT` packs short varlena payloads (<= 126 bytes) into a 1-byte
  // unaligned header (`VARATT_CAN_MAKE_SHORT`), EXCEPT `COPY` (and `pg_restore`)
  // writes 4-byte aligned varlena headers for `STORAGE PLAIN` columns even when
  // `payloadBytes <= 126` (measured live via pageinspect on PG 18.7). Model the
  // conservative 4-byte aligned worst case for `STORAGE PLAIN` so compatible mode
  // never approves additive columns that break `COPY` / `pg_restore`.
  if (col?.storage === "p") {
    const align = Math.max(4, resolveColumnAlignmentBytes(col));
    return alignUpBytes(offset, align) + payloadBytes + 4;
  }
  if (payloadBytes <= 126) {
    return offset + payloadBytes + 1;
  }
  return alignUpBytes(offset, 4) + payloadBytes + 4;
}

function resolveFixedColumnByteWidth(col: CatalogColumnInfo): number | undefined {
  if (col.typeLen !== undefined && col.typeLen > 0) {
    return col.typeLen;
  }
  if (col.typeKind === "e") {
    return 4;
  }
  if (col.typeLen === undefined) {
    const norm = normalizePgTypeForDefaultCheck(col.pgType);
    if (norm === "timestamp with time zone" || /^timestamp\(\d+\) with time zone$/.test(norm)) {
      return 8;
    }
    if (
      norm === "timestamp without time zone" ||
      /^timestamp\(\d+\) without time zone$/.test(norm)
    ) {
      return 8;
    }
    if (norm === "time without time zone" || /^time\(\d+\) without time zone$/.test(norm)) {
      return 8;
    }
    if (norm === "time with time zone" || /^time\(\d+\) with time zone$/.test(norm)) {
      return 12;
    }
    return FIXED_INDEX_COLUMN_BYTES[norm];
  }
  return undefined;
}

/**
 * Verifies physical TOAST/inline storage feasibility for an additive column's
 * `DEFAULT` value so compatible mode never approves a `STORAGE PLAIN` (no TOAST,
 * no compression) or oversized literal default that exceeds PostgreSQL's 8 KiB
 * heap page limit on existing INSERTs that omit the column.
 */
export function hasSafeExtraColumnStorage(col: CatalogColumnInfo): boolean {
  if (!col.hasDefault || isProvablyNullDefaultExpr(col.defaultExpr)) return true;
  const litBytes = measureQuotedDefaultBytes(col.defaultExpr);
  const bpcharPadBytes = extractFixedCharPaddingBytes(col);
  const bitPayloadBytes = extractFixedBitPayloadBytes(col);
  const fixedWidth = resolveFixedColumnByteWidth(col);
  const plainString = isPlainStringVarlenaType(col);
  const effectivePlainStringBytes = plainString && litBytes !== undefined ? litBytes : undefined;
  const effectiveFixedVarlenaBytes =
    bpcharPadBytes !== undefined
      ? litBytes !== undefined
        ? Math.max(litBytes, bpcharPadBytes)
        : bpcharPadBytes
      : bitPayloadBytes;

  if (col.storage === "p") {
    if (fixedWidth !== undefined) {
      return litBytes === undefined || litBytes <= MAX_INLINE_PLAIN_DEFAULT_BYTES;
    }
    if (effectiveFixedVarlenaBytes !== undefined) {
      return effectiveFixedVarlenaBytes <= MAX_INLINE_PLAIN_DEFAULT_BYTES;
    }
    // Variable-length `STORAGE PLAIN` disables both compression and TOAST: accept ONLY
    // plain `text`/`varchar` columns with provably tiny literal defaults (<= 64 bytes).
    // Never infer PostgreSQL binary datum size of non-string types (`integer[]`, `jsonb`,
    // `numeric`, `bytea`, etc.) from their SQL text literal length.
    return (
      effectivePlainStringBytes !== undefined &&
      effectivePlainStringBytes <= MAX_INLINE_PLAIN_DEFAULT_BYTES
    );
  }
  if (col.storage === undefined) {
    const checkBytes = effectiveFixedVarlenaBytes ?? effectivePlainStringBytes;
    if (checkBytes !== undefined && checkBytes > MAX_UNKNOWN_STORAGE_DEFAULT_BYTES) {
      return false;
    }
    return true;
  }
  // EXTENDED ('x'), MAIN ('m'), and EXTERNAL ('e') all permit out-of-line TOAST storage
  // (bounded above at 24 bytes `MAXALIGN(TOAST_POINTER_SIZE)` + `typalign` padding by
  // `checkTableAdditiveTupleWidth`).
  return true;
}

function alignUpBytes(offset: number, align: number): number {
  if (align <= 1) return offset;
  const rem = offset % align;
  return rem === 0 ? offset : offset + (align - rem);
}

const FIXED_COLUMN_ALIGN_BYTES: Readonly<Record<string, number>> = {
  boolean: 1,
  uuid: 1,
  name: 1,
  macaddr8: 1,
  smallint: 2,
  integer: 4,
  oid: 4,
  real: 4,
  date: 4,
  xid: 4,
  macaddr: 4,
  bigint: 8,
  "double precision": 8,
  xid8: 8,
  money: 8,
  pg_lsn: 8,
  interval: 8,
  point: 8,
  line: 8,
  lseg: 8,
  box: 8,
  circle: 8,
};

function resolveColumnAlignmentBytes(col: CatalogColumnInfo): number {
  if (col.typeAlign === "c") return 1;
  if (col.typeAlign === "s") return 2;
  if (col.typeAlign === "i") return 4;
  if (col.typeAlign === "d") return 8;
  if (col.typeKind === "e") return 4;
  const norm = normalizePgTypeForDefaultCheck(col.pgType);
  if (
    norm === "timestamp with time zone" ||
    /^timestamp\(\d+\) with time zone$/.test(norm) ||
    norm === "timestamp without time zone" ||
    /^timestamp\(\d+\) without time zone$/.test(norm) ||
    norm === "time without time zone" ||
    /^time\(\d+\) without time zone$/.test(norm) ||
    norm === "time with time zone" ||
    /^time\(\d+\) with time zone$/.test(norm)
  ) {
    return 8;
  }
  // Never guess a stricter alignment than PostgreSQL actually uses when `typalign` is omitted.
  return FIXED_COLUMN_ALIGN_BYTES[norm] ?? 1;
}

type InsertRowShapeMode =
  "minimalNotNull" | "matchedDefaults" | "allMatchedPopulated" | "allMatchedPostToast";

function isVariableLengthPlainMatchedColumn(col: CatalogColumnInfo): boolean {
  if (col.storage !== "p") return false;
  if (resolveFixedColumnByteWidth(col) !== undefined) return false;
  if (extractFixedBitPayloadBytes(col) !== undefined) return false;
  return true;
}

/**
 * Worst-case inline byte advance of a post-TOAST varlena column (`EXTENDED`/`MAIN`/`EXTERNAL`).
 * Known short payloads (`payload + 1 <= 24`) pack into a 1-byte unaligned header; arbitrary
 * or >= 24-byte values can compress into a 4-byte-header inline datum up to `24` bytes
 * (`MAXALIGN(TOAST_POINTER_SIZE)` in `heaptoast.c`), which requires `typalign` alignment
 * (at least 4 bytes for every PostgreSQL varlena type, up to 8 bytes for `double`/`int8[]`).
 */
function postToastVarlenaInlineOffset(
  offset: number,
  col: CatalogColumnInfo,
  knownPayloadBytes?: number,
): number {
  if (knownPayloadBytes !== undefined && knownPayloadBytes + 1 <= PG_MAX_UNTOASTED_INLINE_BYTES) {
    return offset + knownPayloadBytes + 1;
  }
  const align = Math.max(4, resolveColumnAlignmentBytes(col));
  return alignUpBytes(offset, align) + PG_MAX_UNTOASTED_INLINE_BYTES;
}

interface PlainPayloadOverride {
  readonly colName: string;
  readonly payloadBytes: number;
}

function extractBoundedPlainMaxPayloadBytes(
  col: CatalogColumnInfo,
  maxHeapTupleBytes: number,
): number {
  const bpcharChars = extractFixedCharPaddingBytes(col);
  if (bpcharChars !== undefined) {
    return Math.min(maxHeapTupleBytes, bpcharChars * 4);
  }
  const varcharMax = extractVarcharMaxChars(col);
  if (varcharMax !== undefined) {
    return Math.min(maxHeapTupleBytes, varcharMax * 4);
  }
  // Built-in varlena types with fixed or modifier-bounded maximum binary payloads
  // (Opus R24 L2): `inet`/`cidr` (max 20B), `numeric(p,s)` (2B per base-10000 digit + 8B),
  // and `varbit(n)` (4B bit_len header + ceil(n/8) bytes).
  const norm = normalizePgTypeForDefaultCheck(col.pgType);
  if (col.typeName === "inet" || col.typeName === "cidr" || norm === "inet" || norm === "cidr") {
    return 20;
  }
  if (col.typeName === "numeric" && col.typeMod !== undefined && col.typeMod > 4) {
    const precision = ((col.typeMod - 4) >> 16) & 0xffff;
    if (precision > 0) {
      return Math.min(maxHeapTupleBytes, Math.ceil(precision / 4) * 2 + 8);
    }
  } else {
    const numMatch = /^numeric\((\d+)(?:,\d+)?\)$/.exec(norm);
    if (numMatch !== null) {
      const precision = Number.parseInt(numMatch[1] ?? "0", 10);
      if (Number.isSafeInteger(precision) && precision > 0) {
        return Math.min(maxHeapTupleBytes, Math.ceil(precision / 4) * 2 + 8);
      }
    }
  }
  if (col.typeName === "varbit" && col.typeMod !== undefined && col.typeMod > 0) {
    return Math.min(maxHeapTupleBytes, 4 + Math.ceil(col.typeMod / 8));
  }
  const varbitMatch = /^bit varying\((\d+)\)$/.exec(norm);
  if (varbitMatch !== null) {
    const nbits = Number.parseInt(varbitMatch[1] ?? "0", 10);
    if (Number.isSafeInteger(nbits) && nbits > 0) {
      return Math.min(maxHeapTupleBytes, 4 + Math.ceil(nbits / 8));
    }
  }
  return maxHeapTupleBytes;
}

function estimateSingleInsertShapeInlineBytes(
  physicalCols: readonly CatalogColumnInfo[],
  refColNames: ReadonlySet<string>,
  shapeMode: InsertRowShapeMode,
  maxHeapTupleBytes = 8160,
  plainPayloadOverride?: PlainPayloadOverride,
  physicalAttCount?: number,
): number {
  const totalTupleSlots = Math.max(
    physicalCols.length,
    typeof physicalAttCount === "number" &&
      Number.isInteger(physicalAttCount) &&
      physicalAttCount > 0
      ? physicalAttCount
      : 0,
  );
  // Dropped attributes (`attisdropped`) and virtual generated columns remain in `relnatts`
  // as NULL slots on every constructed heap tuple (`heaptuple.c`), forcing a null bitmap
  // sized to `BITMAPLEN(relnatts) = ceil(relnatts / 8)`.
  let hasProvablyNull = totalTupleSlots > physicalCols.length;
  for (const col of physicalCols) {
    const isMatched = refColNames.has(col.name);
    const isIdentity = col.identity === "a" || col.identity === "d";
    const hasNonNullDefault =
      isIdentity || (col.hasDefault && !isProvablyNullDefaultExpr(col.defaultExpr));
    if (!isMatched) {
      if (!hasNonNullDefault) hasProvablyNull = true;
    } else if (shapeMode === "matchedDefaults" && !col.notNull && !hasNonNullDefault) {
      hasProvablyNull = true;
    }
  }

  let offset = alignUpBytes(23 + (hasProvablyNull ? Math.ceil(totalTupleSlots / 8) : 0), 8);
  if (offset < 24) offset = 24;

  for (const col of physicalCols) {
    const isMatched = refColNames.has(col.name);
    const isIdentity = col.identity === "a" || col.identity === "d";
    const hasNonNullDefault =
      isIdentity || (col.hasDefault && !isProvablyNullDefaultExpr(col.defaultExpr));
    const populatedByDefault = !isMatched
      ? hasNonNullDefault
      : shapeMode === "matchedDefaults" && hasNonNullDefault;
    const populated = isMatched
      ? shapeMode === "allMatchedPopulated" ||
        shapeMode === "allMatchedPostToast" ||
        col.notNull ||
        populatedByDefault
      : populatedByDefault;
    if (!populated) continue;

    if (
      plainPayloadOverride !== undefined &&
      isMatched &&
      col.name === plainPayloadOverride.colName
    ) {
      offset = varlenaInlineOffset(offset, plainPayloadOverride.payloadBytes, col);
      continue;
    }

    const fixedWidth = resolveFixedColumnByteWidth(col);
    if (fixedWidth !== undefined) {
      const align = resolveColumnAlignmentBytes(col);
      offset = alignUpBytes(offset, align) + fixedWidth;
      continue;
    }

    // Known fixed-length padded varlena types (`character(n)` and `bit(n)`):
    // physical width applies equally to matched AND extra columns.
    const bpcharPad = extractFixedCharPaddingBytes(col);
    const bitPayload = extractFixedBitPayloadBytes(col);
    const fixedVarlenaPayload = bpcharPad ?? bitPayload;
    if (fixedVarlenaPayload !== undefined) {
      if (col.storage === "p") {
        // In UTF-8 databases, `character(n)` with `STORAGE PLAIN` holds at least `n` ASCII
        // bytes (shapes 1–3) and up to `4 * n` UTF-8 bytes in `allMatchedPostToast`.
        const payload =
          bpcharPad !== undefined &&
          isMatched &&
          !populatedByDefault &&
          shapeMode === "allMatchedPostToast"
            ? bpcharPad * 4
            : fixedVarlenaPayload;
        offset = varlenaInlineOffset(offset, payload, col);
      } else {
        offset = postToastVarlenaInlineOffset(offset, col, fixedVarlenaPayload);
      }
      continue;
    }

    // General variable-length column:
    if (isMatched && !populatedByDefault) {
      if (shapeMode === "allMatchedPostToast") {
        if (col.storage === "p") {
          const varcharMax = extractVarcharMaxChars(col);
          if (varcharMax !== undefined) {
            // Bounded `varchar(n)` with `STORAGE PLAIN` (UTF-8 worst-case: 4 bytes/char).
            offset = varlenaInlineOffset(offset, varcharMax * 4, col);
          } else {
            offset = postToastVarlenaInlineOffset(offset, col);
          }
        } else {
          // Any EXTENDED/MAIN/EXTERNAL varlena stays <= 24B (`MAXALIGN(TOAST_POINTER_SIZE)`)
          // plus `typalign` alignment padding for compressed 4-byte-header inline values.
          offset = postToastVarlenaInlineOffset(offset, col);
        }
      } else {
        // Minimal valid value for matched varlena column without default:
        // 4-byte aligned header under COPY for STORAGE PLAIN, 1-byte short header otherwise.
        offset = varlenaInlineOffset(offset, 0, col);
      }
      continue;
    }

    // Extra or default-populated variable-length column:
    // ONLY plain `text`/`varchar` quoted string literals have a provably exact inline byte
    // width without running PostgreSQL type input functions. For ALL other varlena types
    // (`integer[]`, `jsonb`, `numeric`, `bytea`, `tsvector`, domains, expressions, etc.),
    // use PostgreSQL's 24-byte post-TOAST inline bound (`MAXALIGN(TOAST_POINTER_SIZE)`)
    // plus `typalign` alignment padding so neither compressed inline datums nor wide
    // non-text defaults can slip past.
    const litBytes = isPlainStringVarlenaType(col)
      ? measureQuotedDefaultBytes(col.defaultExpr)
      : undefined;
    if (col.storage === "p") {
      if (litBytes !== undefined) {
        offset = varlenaInlineOffset(offset, litBytes, col);
      } else {
        // Unknown-size `STORAGE PLAIN` default cannot be TOASTed; fail closed.
        offset += maxHeapTupleBytes + 1;
      }
    } else if (litBytes !== undefined) {
      offset = postToastVarlenaInlineOffset(offset, col, litBytes);
    } else {
      offset = postToastVarlenaInlineOffset(offset, col);
    }
  }
  return alignUpBytes(offset, 8);
}

/**
 * Computes the exact maximum byte payload fitting `<= maxHeapTupleBytes` in a
 * matched `STORAGE PLAIN` column at its real physical position & alignment
 * (across `[minPayloadBytes, upperPayloadBytes]`).
 * Returns `-1` if even `minPayloadBytes` overflows the heap tuple limit.
 */
function maxFittingPlainPayloadBytes(
  physicalCols: readonly CatalogColumnInfo[],
  refColNames: ReadonlySet<string>,
  shapeMode: InsertRowShapeMode,
  targetColName: string,
  minPayloadBytes: number,
  upperPayloadBytes: number,
  maxHeapTupleBytes: number,
  physicalAttCount?: number,
): number {
  if (minPayloadBytes > upperPayloadBytes) return -1;
  const minSize = estimateSingleInsertShapeInlineBytes(
    physicalCols,
    refColNames,
    shapeMode,
    maxHeapTupleBytes,
    { colName: targetColName, payloadBytes: minPayloadBytes },
    physicalAttCount,
  );
  if (minSize > maxHeapTupleBytes) return -1;
  let lo = minPayloadBytes;
  let hi = upperPayloadBytes;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    const sz = estimateSingleInsertShapeInlineBytes(
      physicalCols,
      refColNames,
      shapeMode,
      maxHeapTupleBytes,
      { colName: targetColName, payloadBytes: mid },
      physicalAttCount,
    );
    if (sz <= maxHeapTupleBytes) {
      lo = mid;
    } else {
      hi = mid - 1;
    }
  }
  return lo;
}

/**
 * Bounded exact dynamic program over PostgreSQL heap tuple offsets `[0 .. maxHeapTupleBytes]`
 * computing EVERY jointly reachable `(hasNull, byteOffset)` produced by ANY legal combination
 * of matched reference column values (accounting for nullability, `typalign`, `STORAGE PLAIN`
 * bounded/unbounded payload ranges under both `INSERT` 1-byte and `COPY` 4-byte headers,
 * post-TOAST inline bounds for `EXTENDED`/`MAIN`/`EXTERNAL` columns, and `relnatts` dropped-
 * column null-bitmap slots), then appending live's extra default-populated columns.
 *
 * Because PostgreSQL's tuple header `t_hoff = MAXALIGN(23 + bitmapBytes)` is always a multiple
 * of 8 and every `typalign` divides 8, any `deltaHdr` shift preserves exact alignment of all
 * matched prefix columns, so O(C * maxHeapTupleBytes) with difference arrays solves the exact
 * joint multi-column reachability problem (including intermediate multi-column combinations such
 * as 3 x `varchar(1500) STORAGE PLAIN` + `bigint DEFAULT 0`).
 */
function checkJointReachableTupleWidthDp(
  livePhysical: readonly CatalogColumnInfo[],
  refPhysical: readonly CatalogColumnInfo[],
  refColNames: ReadonlySet<string>,
  maxHeapTupleBytes: number,
  livePhysicalAttCount?: number,
  refPhysicalAttCount?: number,
): {
  readonly regressed: boolean;
  readonly maxBreakingLiveBytes: number;
  readonly lostHeadroomBytes: number;
} {
  // Verify matched columns appear in identical relative order in live with extras appended
  // (true for every PostgreSQL `ALTER TABLE ADD COLUMN` deployment).
  const liveMatched: CatalogColumnInfo[] = [];
  const liveExtras: CatalogColumnInfo[] = [];
  let seenExtra = false;
  for (const col of livePhysical) {
    if (refColNames.has(col.name)) {
      if (seenExtra) {
        return { regressed: false, maxBreakingLiveBytes: 0, lostHeadroomBytes: 0 };
      }
      liveMatched.push(col);
    } else {
      seenExtra = true;
      liveExtras.push(col);
    }
  }
  if (
    liveMatched.length !== refPhysical.length ||
    !liveMatched.every((c, i) => c.name === refPhysical[i]?.name)
  ) {
    return { regressed: false, maxBreakingLiveBytes: 0, lostHeadroomBytes: 0 };
  }

  const refTotalSlots = Math.max(
    refPhysical.length,
    typeof refPhysicalAttCount === "number" &&
      Number.isInteger(refPhysicalAttCount) &&
      refPhysicalAttCount > 0
      ? refPhysicalAttCount
      : 0,
  );
  const liveTotalSlots = Math.max(
    livePhysical.length,
    typeof livePhysicalAttCount === "number" &&
      Number.isInteger(livePhysicalAttCount) &&
      livePhysicalAttCount > 0
      ? livePhysicalAttCount
      : 0,
  );

  const isExtraPopulatedNonNull = (col: CatalogColumnInfo): boolean =>
    col.identity === "a" ||
    col.identity === "d" ||
    (col.hasDefault && !isProvablyNullDefaultExpr(col.defaultExpr));

  const liveExtraHasNull = liveExtras.some((c) => !isExtraPopulatedNonNull(c));
  const refMustHaveNull = refTotalSlots > refPhysical.length;
  const liveMustHaveNull = liveTotalSlots > livePhysical.length || liveExtraHasNull;

  const headerBytes = (slots: number, hasNull: boolean): number => {
    const raw = alignUpBytes(23 + (hasNull ? Math.ceil(slots / 8) : 0), 8);
    return Math.max(raw, 24);
  };
  const refHdrNoNull = headerBytes(refTotalSlots, false);
  const refHdrWithNull = headerBytes(refTotalSlots, true);
  const nullHdrDelta = refHdrWithNull - refHdrNoNull;

  const deltaHdrNoNull = headerBytes(liveTotalSlots, liveMustHaveNull) - refHdrNoNull;
  const deltaHdrWithNull = headerBytes(liveTotalSlots, true) - refHdrWithNull;

  // Compute exact end byte offset after appending all populated live extra columns
  // from a given starting offset `startOffset`.
  const appendLiveExtrasEnd = (startOffset: number): number => {
    let offset = startOffset;
    for (const col of liveExtras) {
      if (!isExtraPopulatedNonNull(col)) continue;
      const fixedWidth = resolveFixedColumnByteWidth(col);
      if (fixedWidth !== undefined) {
        offset = alignUpBytes(offset, resolveColumnAlignmentBytes(col)) + fixedWidth;
        continue;
      }
      const bpcharPad = extractFixedCharPaddingBytes(col);
      const bitPayload = extractFixedBitPayloadBytes(col);
      const fixedVarlenaPayload = bpcharPad ?? bitPayload;
      if (fixedVarlenaPayload !== undefined) {
        offset =
          col.storage === "p"
            ? varlenaInlineOffset(offset, fixedVarlenaPayload, col)
            : postToastVarlenaInlineOffset(offset, col, fixedVarlenaPayload);
        continue;
      }
      const litBytes = isPlainStringVarlenaType(col)
        ? measureQuotedDefaultBytes(col.defaultExpr)
        : undefined;
      if (col.storage === "p") {
        if (litBytes !== undefined) {
          offset = varlenaInlineOffset(offset, litBytes, col);
        } else {
          offset += maxHeapTupleBytes + 1;
        }
      } else if (litBytes !== undefined) {
        offset = postToastVarlenaInlineOffset(offset, col, litBytes);
      } else {
        offset = postToastVarlenaInlineOffset(offset, col);
      }
    }
    return alignUpBytes(offset, 8);
  };

  // Fast exit when live adds zero extra header bytes AND zero populated extra columns.
  const hasPopulatedExtra = liveExtras.some(isExtraPopulatedNonNull);
  if (!hasPopulatedExtra && deltaHdrNoNull <= 0 && deltaHdrWithNull <= 0) {
    return { regressed: false, maxBreakingLiveBytes: 0, lostHeadroomBytes: 0 };
  }

  const M = maxHeapTupleBytes;
  const reachNoNull = new Uint8Array(M + 1);
  const reachWithNull = new Uint8Array(M + 1);
  if (!refMustHaveNull) {
    if (refHdrNoNull <= M) reachNoNull[refHdrNoNull] = 1;
  } else if (refHdrWithNull <= M) {
    reachWithNull[refHdrWithNull] = 1;
  }

  const nextNoNull = new Uint8Array(M + 1);
  const nextWithNull = new Uint8Array(M + 1);
  const diffNoNull = new Int32Array(M + 2);
  const diffWithNull = new Int32Array(M + 2);

  const addInterval = (diff: Int32Array, lo: number, hi: number): void => {
    if (lo > M || hi < lo) return;
    const clampedLo = Math.max(lo, 0);
    const clampedHi = Math.min(hi, M);
    diff[clampedLo] = (diff[clampedLo] ?? 0) + 1;
    diff[clampedHi + 1] = (diff[clampedHi + 1] ?? 0) - 1;
  };

  const applyColumnTransition = (
    col: CatalogColumnInfo,
    src: Uint8Array,
    dstPoint: Uint8Array,
    dstDiff: Int32Array,
  ): void => {
    const fixedWidth = resolveFixedColumnByteWidth(col);
    if (fixedWidth !== undefined) {
      const align = resolveColumnAlignmentBytes(col);
      for (let x = 0; x <= M; x += 1) {
        if (src[x] === 0) continue;
        const end = alignUpBytes(x, align) + fixedWidth;
        if (end <= M) dstPoint[end] = 1;
      }
      return;
    }

    const bpcharPad = extractFixedCharPaddingBytes(col);
    const bitPayload = extractFixedBitPayloadBytes(col);
    const colAlign = resolveColumnAlignmentBytes(col);

    if (col.storage === "p") {
      const plainAlign = Math.max(4, colAlign);
      const pMin = bitPayload ?? bpcharPad ?? 0;
      const pMax =
        bitPayload !== undefined
          ? bitPayload
          : bpcharPad !== undefined
            ? Math.min(M, bpcharPad * 4)
            : extractBoundedPlainMaxPayloadBytes(col, M);
      const shortHi = Math.min(pMax, 126);
      for (let x = 0; x <= M; x += 1) {
        if (src[x] === 0) continue;
        // Under INSERT, short varlena payloads (<= 126B) can pack into 1-byte headers.
        if (pMin <= 126) {
          addInterval(dstDiff, x + 1 + pMin, x + 1 + shortHi);
        }
        // Under COPY (all payloads) and INSERT (> 126B), PG writes 4-byte aligned headers.
        const aligned4 = alignUpBytes(x, plainAlign) + 4;
        addInterval(dstDiff, aligned4 + pMin, aligned4 + pMax);
      }
      return;
    }

    // TOASTable (EXTENDED / MAIN / EXTERNAL) varlena column:
    // Near the 8 KiB heap tuple ceiling, PostgreSQL's toaster compresses/externalizes
    // large values down to <= 24B (`MAXALIGN(TOAST_POINTER_SIZE)`), while small values
    // stay inline down to the minimum valid representation.
    const fixedVarlena = bpcharPad ?? bitPayload;
    const varcharMax = extractVarcharMaxChars(col);
    for (let x = 0; x <= M; x += 1) {
      if (src[x] === 0) continue;
      if (bitPayload !== undefined) {
        const end = postToastVarlenaInlineOffset(x, col, bitPayload);
        if (end <= M) dstPoint[end] = 1;
      } else if (bpcharPad !== undefined) {
        const lo = postToastVarlenaInlineOffset(x, col, bpcharPad);
        const hi = postToastVarlenaInlineOffset(x, col, bpcharPad * 4);
        addInterval(dstDiff, lo, hi);
      } else if (varcharMax !== undefined && varcharMax * 4 < 24) {
        const lo = x + 1;
        const hi = postToastVarlenaInlineOffset(x, col, varcharMax * 4);
        addInterval(dstDiff, lo, hi);
      } else {
        const lo = x + 1;
        const hi = postToastVarlenaInlineOffset(x, col, fixedVarlena);
        addInterval(dstDiff, lo, hi);
      }
    }
  };

  for (const col of refPhysical) {
    nextNoNull.fill(0);
    nextWithNull.fill(0);
    diffNoNull.fill(0);
    diffWithNull.fill(0);

    // NULL branch for nullable columns (transitions noNull -> withNull shifting by nullHdrDelta).
    if (!col.notNull) {
      for (let x = 0; x <= M; x += 1) {
        if (reachNoNull[x] !== 0) {
          const shifted = x + nullHdrDelta;
          if (shifted <= M) nextWithNull[shifted] = 1;
        }
        if (reachWithNull[x] !== 0) {
          nextWithNull[x] = 1;
        }
      }
    }

    // Non-NULL branch preserves each nullness lane.
    applyColumnTransition(col, reachNoNull, nextNoNull, diffNoNull);
    applyColumnTransition(col, reachWithNull, nextWithNull, diffWithNull);

    let accNo = 0;
    let accWith = 0;
    for (let x = 0; x <= M; x += 1) {
      accNo += diffNoNull[x] ?? 0;
      accWith += diffWithNull[x] ?? 0;
      reachNoNull[x] = nextNoNull[x] !== 0 || accNo > 0 ? 1 : 0;
      reachWithNull[x] = nextWithNull[x] !== 0 || accWith > 0 ? 1 : 0;
    }
  }

  let maxBreakingLiveBytes = 0;
  let lostHeadroomBytes = 0;
  for (let x = 0; x <= M; x += 1) {
    if (alignUpBytes(x, 8) > M) continue;
    if (reachNoNull[x] !== 0) {
      const liveEnd = appendLiveExtrasEnd(x + deltaHdrNoNull);
      if (liveEnd > M) {
        maxBreakingLiveBytes = Math.max(maxBreakingLiveBytes, liveEnd);
        lostHeadroomBytes = Math.max(lostHeadroomBytes, liveEnd - M);
      }
    }
    if (reachWithNull[x] !== 0) {
      const liveEnd = appendLiveExtrasEnd(x + deltaHdrWithNull);
      if (liveEnd > M) {
        maxBreakingLiveBytes = Math.max(maxBreakingLiveBytes, liveEnd);
        lostHeadroomBytes = Math.max(lostHeadroomBytes, liveEnd - M);
      }
    }
  }

  return {
    regressed: maxBreakingLiveBytes > M,
    maxBreakingLiveBytes,
    lostHeadroomBytes,
  };
}

/**
 * Evaluates sound physical heap tuple widths across existing INSERT/COPY shapes
 * using real `pg_type.typalign`, `pg_class.relnatts` (including dropped-column
 * null-bitmap slots), `character(n)`/`bit(n)` padding, PostgreSQL's 24-byte
 * post-TOAST inline bound (`MAXALIGN(TOAST_POINTER_SIZE)` in `heaptoast.c`),
 * per-column `STORAGE PLAIN` headroom, AND an exact bounded dynamic program over
 * `[0 .. maxHeapTupleBytes]` proving joint multi-column tuple-width preservation.
 */
export function checkTableAdditiveTupleWidth(
  liveCols: readonly CatalogColumnInfo[],
  refCols: readonly CatalogColumnInfo[],
  maxHeapTupleBytes: number,
  livePhysicalAttCount?: number,
  refPhysicalAttCount?: number,
): {
  readonly incompatible: boolean;
  readonly minInlineBytes: number;
  readonly lostPlainHeadroomBytes?: number | undefined;
} {
  const livePhysical = liveCols.filter((c) => c.generatedKind !== "v");
  const refPhysical = refCols.filter((c) => c.generatedKind !== "v");
  const refColNames = new Set(refCols.map((c) => c.name));
  const liveTotalSlots = Math.max(
    liveCols.length,
    typeof livePhysicalAttCount === "number" && Number.isInteger(livePhysicalAttCount)
      ? livePhysicalAttCount
      : 0,
  );

  const liveMinimal = estimateSingleInsertShapeInlineBytes(
    livePhysical,
    refColNames,
    "minimalNotNull",
    maxHeapTupleBytes,
    undefined,
    livePhysicalAttCount,
  );
  const liveDefaults = estimateSingleInsertShapeInlineBytes(
    livePhysical,
    refColNames,
    "matchedDefaults",
    maxHeapTupleBytes,
    undefined,
    livePhysicalAttCount,
  );
  const refAllMatched = estimateSingleInsertShapeInlineBytes(
    refPhysical,
    refColNames,
    "allMatchedPopulated",
    maxHeapTupleBytes,
    undefined,
    refPhysicalAttCount,
  );
  const liveAllMatched = estimateSingleInsertShapeInlineBytes(
    livePhysical,
    refColNames,
    "allMatchedPopulated",
    maxHeapTupleBytes,
    undefined,
    livePhysicalAttCount,
  );
  const refAllPostToast = estimateSingleInsertShapeInlineBytes(
    refPhysical,
    refColNames,
    "allMatchedPostToast",
    maxHeapTupleBytes,
    undefined,
    refPhysicalAttCount,
  );
  const liveAllPostToast = estimateSingleInsertShapeInlineBytes(
    livePhysical,
    refColNames,
    "allMatchedPostToast",
    maxHeapTupleBytes,
    undefined,
    livePhysicalAttCount,
  );

  // For EVERY matched variable-length `STORAGE PLAIN` column (bounded or unbounded,
  // e.g. `varchar(2034)`, `character(2034)`, `text`, `numeric(12,2)`, `inet`, `varbit(16)`),
  // evaluate its exact maximum fitting payload at its actual physical position & alignment
  // (including tuple header, `relnatts` null bitmap, and sibling columns) in both reference
  // and live. Small bounded columns (`varchar(100)`, `numeric(12,2)`, `inet`, `varbit(16)`)
  // keep `liveMax === refMax` (zero false positives), while boundary columns (`varchar(2034)`,
  // `text` with dropped-column null-bitmap expansion) are caught immediately.
  let lostPlainHeadroomBytes = 0;
  for (const col of refPhysical) {
    if (!isVariableLengthPlainMatchedColumn(col)) continue;
    const bpcharChars = extractFixedCharPaddingBytes(col);
    const minPayloadBytes = bpcharChars ?? 0;
    const upperPayloadBytes = extractBoundedPlainMaxPayloadBytes(col, maxHeapTupleBytes);
    const modes: readonly InsertRowShapeMode[] = col.notNull
      ? ["minimalNotNull", "allMatchedPopulated", "allMatchedPostToast"]
      : ["allMatchedPopulated", "allMatchedPostToast"];
    for (const mode of modes) {
      const refMax = maxFittingPlainPayloadBytes(
        refPhysical,
        refColNames,
        mode,
        col.name,
        minPayloadBytes,
        upperPayloadBytes,
        maxHeapTupleBytes,
        refPhysicalAttCount,
      );
      if (refMax < minPayloadBytes) continue;
      const liveMax = maxFittingPlainPayloadBytes(
        livePhysical,
        refColNames,
        mode,
        col.name,
        minPayloadBytes,
        upperPayloadBytes,
        maxHeapTupleBytes,
        livePhysicalAttCount,
      );
      if (liveMax < refMax) {
        lostPlainHeadroomBytes = Math.max(
          lostPlainHeadroomBytes,
          refMax - Math.max(minPayloadBytes - 1, liveMax),
        );
      }
    }
  }
  const jointDp = checkJointReachableTupleWidthDp(
    livePhysical,
    refPhysical,
    refColNames,
    maxHeapTupleBytes,
    livePhysicalAttCount,
    refPhysicalAttCount,
  );
  if (jointDp.regressed && refPhysical.some(isVariableLengthPlainMatchedColumn)) {
    lostPlainHeadroomBytes = Math.max(lostPlainHeadroomBytes, jointDp.lostHeadroomBytes);
  }
  const plainHeadroomRegressed = lostPlainHeadroomBytes > 0;

  const allMatchedRegressed =
    refAllMatched <= maxHeapTupleBytes && liveAllMatched > maxHeapTupleBytes;
  const allPostToastRegressed =
    refAllPostToast <= maxHeapTupleBytes && liveAllPostToast > maxHeapTupleBytes;
  const minInlineBytes = Math.max(
    liveMinimal,
    liveDefaults,
    allMatchedRegressed ? liveAllMatched : 0,
    allPostToastRegressed ? liveAllPostToast : 0,
    jointDp.regressed ? jointDp.maxBreakingLiveBytes : 0,
  );
  return {
    incompatible:
      liveTotalSlots > MAX_PG_TUPLE_COLUMNS ||
      minInlineBytes > maxHeapTupleBytes ||
      allMatchedRegressed ||
      allPostToastRegressed ||
      plainHeadroomRegressed ||
      jointDp.regressed,
    minInlineBytes,
    ...(plainHeadroomRegressed ? { lostPlainHeadroomBytes } : {}),
  };
}

const MIN_SAFE_IDENTITY_REMAINING = 1_000_000n;
const MIN_SAFE_IDENTITY_CACHE_ALLOCATIONS = 1_000n;

export function hasSafeExtraIdentitySequence(col: CatalogColumnInfo): boolean {
  if (col.identity !== "a" && col.identity !== "d") return false;
  const seq = col.identitySequence;
  if (seq === undefined || seq === null) return false;
  if (seq.persistence !== "p") return false;
  if (seq.readable === false) return false;
  // `smallint` identity sequences have at most 65,535 values total and are never
  // considered high-capacity for uncoordinated expand-phase writes (even with CYCLE).
  if (normalizePgTypeForDefaultCheck(seq.dataType) === "smallint") {
    return false;
  }
  try {
    const start = BigInt(seq.start);
    const inc = BigInt(seq.increment);
    const min = BigInt(seq.minValue);
    const max = BigInt(seq.maxValue);
    const cache = BigInt(seq.cache);
    if (inc === 0n || cache < 1n || start < min || start > max || min > max) return false;
    const absInc = inc > 0n ? inc : -inc;
    if (seq.cycle) {
      const span = (max - min) / absInc + 1n;
      return (
        span >= MIN_SAFE_IDENTITY_REMAINING && span / cache >= MIN_SAFE_IDENTITY_CACHE_ALLOCATIONS
      );
    }
    // Fail closed when live sequence capacity evidence (`lastValue` / `isCalled`) is
    // absent on a non-cycling extra identity sequence (partial/cached snapshots cannot
    // prove remaining headroom by falling back to `start`).
    if (
      seq.lastValue === undefined ||
      seq.lastValue === null ||
      seq.isCalled === undefined ||
      seq.isCalled === null
    ) {
      return false;
    }
    const last = BigInt(seq.lastValue);
    const remaining =
      seq.isCalled === false
        ? inc > 0n
          ? last > max
            ? 0n
            : (max - last) / inc + 1n
          : last < min
            ? 0n
            : (last - min) / -inc + 1n
        : inc > 0n
          ? last >= max
            ? 0n
            : (max - last) / inc
          : last <= min
            ? 0n
            : (last - min) / -inc;
    return (
      remaining >= MIN_SAFE_IDENTITY_REMAINING &&
      remaining / cache >= MIN_SAFE_IDENTITY_CACHE_ALLOCATIONS
    );
  } catch {
    return false;
  }
}

const FIXED_INDEX_COLUMN_BYTES: Readonly<Record<string, number>> = {
  boolean: 1,
  smallint: 2,
  integer: 4,
  oid: 4,
  real: 4,
  date: 4,
  xid: 4,
  bigint: 8,
  "double precision": 8,
  xid8: 8,
  money: 8,
  pg_lsn: 8,
  uuid: 16,
  interval: 16,
  point: 16,
  inet: 24,
  cidr: 24,
  macaddr: 8,
  macaddr8: 16,
  line: 24,
  circle: 24,
  lseg: 32,
  box: 32,
};

export const UNBOUNDED_PG_BUILTIN_NAMES = new Set<string>([
  "text",
  "bytea",
  "json",
  "jsonb",
  "xml",
  "varchar",
  "character varying",
  "character",
  "bpchar",
  "char",
  "numeric",
  "decimal",
  "bit",
  "bit varying",
  "varbit",
  "tsvector",
  "tsquery",
  "path",
  "polygon",
]);

/**
 * Derives PostgreSQL's conservative maximum safe B-tree index tuple size from
 * `block_size` (`BTMaxItemSize` in `src/include/access/nbtree.h`:
 * `MAXALIGN_DOWN((BLCKSZ - MAXALIGN(PageHeader) - MAXALIGN(BTPageOpaqueData)) / 3 - sizeof(ItemIdData))`),
 * capped conservatively at 2,000 bytes on standard 8 KiB pages and scaling down
 * proportionally on 4 KiB / 2 KiB PostgreSQL builds.
 */
function resolveMaxSafeBtreeIndexTupleBytes(blockSize: number | undefined): number {
  const bs =
    typeof blockSize === "number" && Number.isInteger(blockSize) && blockSize >= 1024
      ? blockSize
      : DEFAULT_PG_BLOCK_SIZE_BYTES;
  const btMaxItemSize = Math.floor((Math.floor((bs - 24 - 16) / 3) - 4) / 8) * 8;
  // Reserve conservative headroom for posting-list / deduplication overhead while matching
  // the 2,000-byte budget on 8 KiB builds (`btMaxItemSize = 2704`) and staying strictly
  // below `BTMaxItemSize` on smaller page builds (`1344` on 4 KiB -> `1280`).
  return Math.min(2000, Math.max(0, btMaxItemSize - 64));
}

function boundedColumnMaxBytes(
  col: CatalogColumnInfo,
  enumTypes: ReadonlySet<string>,
): number | undefined {
  if (col.isDomain === true) return undefined;
  // Prefer catalog-authoritative `pg_type` metadata whenever present so user-defined
  // type names (e.g. `public."Text"`) can NEVER collide with built-in PostgreSQL types.
  if (col.typeKind !== undefined) {
    if (col.typeKind === "e") return 4;
    if (col.typeKind !== "b") return undefined;
    if (col.typeSchema !== "pg_catalog") return undefined;
    if (col.typeLen !== undefined && Number.isInteger(col.typeLen) && col.typeLen > 0) {
      return col.typeLen;
    }
    if (col.typeName === "inet" || col.typeName === "cidr") return 24;
    if (
      (col.typeName === "varchar" || col.typeName === "bpchar") &&
      col.typeMod !== undefined &&
      col.typeMod > 4
    ) {
      const maxLen = col.typeMod - 4;
      if (maxLen > 0 && maxLen <= 255) return maxLen * 4 + 4;
      return undefined;
    }
    if (col.typeName === "numeric" && col.typeMod !== undefined && col.typeMod > 4) {
      const precision = ((col.typeMod - 4) >> 16) & 0xffff;
      if (precision > 0 && precision <= 100) return Math.ceil(precision / 2) + 8;
      return undefined;
    }
    if (
      (col.typeName === "bit" || col.typeName === "varbit") &&
      col.typeMod !== undefined &&
      col.typeMod > 0 &&
      col.typeMod <= 2048
    ) {
      return Math.ceil(col.typeMod / 8) + 8;
    }
    return undefined;
  }

  // Fallback for synthetic unit-test snapshots lacking direct `pg_type` metadata.
  const norm = normalizePgTypeForDefaultCheck(col.pgType);
  if (norm.endsWith("[]")) return undefined;
  const fixed = FIXED_INDEX_COLUMN_BYTES[norm];
  if (fixed !== undefined) return fixed;
  if (/^timestamp(?:\(\d+\))? with(?:out)? time zone$/.test(norm)) return 8;
  if (/^time(?:\(\d+\))? without time zone$/.test(norm)) return 8;
  if (/^time(?:\(\d+\))? with time zone$/.test(norm)) return 12;
  const numSpec = /^numeric\((\d+)(?:,(\d+))?\)$/.exec(norm);
  if (numSpec !== null) {
    const precision = Number.parseInt(numSpec[1] ?? "0", 10);
    if (Number.isSafeInteger(precision) && precision > 0 && precision <= 100) {
      return Math.ceil(precision / 2) + 8;
    }
    return undefined;
  }
  const strSpec = /^(?:character varying|character)\((\d+)\)$/.exec(norm);
  if (strSpec !== null) {
    const maxLen = Number.parseInt(strSpec[1] ?? "0", 10);
    if (Number.isSafeInteger(maxLen) && maxLen > 0 && maxLen <= 255) {
      return maxLen * 4 + 4;
    }
    return undefined;
  }
  // Never match bare built-in type names against synthetic enum inventories, and
  // match rendered `format_type` enum spellings case-sensitively with quotes intact.
  const trimmed = col.pgType.trim();
  if (!UNBOUNDED_PG_BUILTIN_NAMES.has(norm) && enumTypes.has(trimmed)) {
    return 4;
  }
  return undefined;
}

const SYNTHETICALLY_HASHABLE_SCALAR_TYPES = new Set<string>([
  "boolean",
  "smallint",
  "integer",
  "bigint",
  "real",
  "double precision",
  "numeric",
  "text",
  "character varying",
  "varchar",
  "character",
  "bpchar",
  "bytea",
  "uuid",
  "date",
  "interval",
  "inet",
  "cidr",
  "macaddr",
  "macaddr8",
  "oid",
  "xid",
  "xid8",
  "jsonb",
  "bit",
  "bit varying",
  "varbit",
  "name",
  "char",
  "pg_lsn",
  "int4range",
  "int8range",
  "numrange",
  "tsrange",
  "tstzrange",
  "daterange",
  "int4multirange",
  "int8multirange",
  "nummultirange",
  "tsmultirange",
  "tstzmultirange",
  "datemultirange",
]);

function isSyntheticallyHashableBaseType(
  normType: string,
  enumTypes: ReadonlySet<string>,
): boolean {
  if (SYNTHETICALLY_HASHABLE_SCALAR_TYPES.has(normType)) return true;
  if (/^timestamp(?:\(\d+\))? with(?:out)? time zone$/.test(normType)) return true;
  if (/^time(?:\(\d+\))? with(?:out)? time zone$/.test(normType)) return true;
  if (
    /^(?:character varying|varchar|character|bpchar|numeric|bit|bit varying|varbit)\(/.test(
      normType,
    )
  ) {
    return true;
  }
  return enumTypes.has(normType);
}

/**
 * Fallback hash-opclass safety check for synthetic unit-test snapshots lacking live
 * PostgreSQL `pg_opclass` introspection (`hashOpsSupported === undefined`). Rejects
 * polymorphic arrays/domains/composites whose element type lacks built-in hash support
 * (e.g. `json[]`, `xml[]`, `box[]`, `point[]`).
 */
function isSyntheticallyHashableColumn(
  col: CatalogColumnInfo,
  enumTypes: ReadonlySet<string>,
): boolean {
  if (col.isDomain === true) return false;
  if (col.typeKind === "e") return true;
  if (col.typeKind === "c") return false;
  const trimmed = col.pgType.trim();
  if (enumTypes.has(trimmed)) return true;
  const norm = normalizePgTypeForDefaultCheck(trimmed);
  if (norm.endsWith("[]")) {
    const elemRaw = trimmed.replace(/(?:\[\])+$/, "").trim();
    const elemNorm = normalizePgTypeForDefaultCheck(elemRaw);
    if (enumTypes.has(elemRaw)) return true;
    return isSyntheticallyHashableBaseType(elemNorm, enumTypes);
  }
  return isSyntheticallyHashableBaseType(norm, enumTypes);
}

export function isBoundedExtraIndex(
  idx: CatalogIndexInfo,
  colsByRel: ReadonlyMap<string, ReadonlyMap<string, CatalogColumnInfo>>,
  enumTypes: ReadonlySet<string>,
  blockSize?: number | undefined,
): { readonly safe: boolean; readonly detail?: string } {
  if (idx.method !== "btree" && idx.method !== "hash") {
    return {
      safe: false,
      detail: `access method "${idx.method}" has unverified per-entry write bounds`,
    };
  }
  if (idx.includeColumns === undefined && /\bINCLUDE\s*\(/i.test(idx.definition)) {
    return {
      safe: false,
      detail: "INCLUDE columns are not introspected and may contain unbounded values",
    };
  }
  const relCols = colsByRel.get(tupleKey(idx.schema, idx.table));
  if (relCols === undefined) {
    return { safe: false, detail: "target relation columns unavailable for index-size check" };
  }
  const allCols = [...idx.columns, ...(idx.includeColumns ?? [])];
  if (allCols.length === 0) {
    return { safe: false, detail: "index declares no introspected column keys" };
  }
  // PostgreSQL hash indexes store only a 4-byte uint32 hash code in the index tuple
  // (never the raw datum bytes), and do not support INCLUDE columns. However, polymorphic
  // hash opclasses (`array_ops`, `range_ops`, `multirange_ops`, `record_ops`) succeed at
  // `CREATE INDEX` time on empty tables even when an element/subtype lacks a hash function
  // (e.g. `json[]` fails every non-null INSERT at runtime). Require catalog-proved
  // `hashOpsSupported` (or provably hashable built-in scalar/enum elements on synthetic snapshots).
  if (idx.method === "hash") {
    if (idx.hashOpsSupported === false) {
      return {
        safe: false,
        detail:
          "hash index uses a polymorphic operator class whose concrete column/element type lacks PostgreSQL runtime hash support (e.g. json[])",
      };
    }
    for (const colName of allCols) {
      if (colName === "") {
        return { safe: false, detail: "index contains an expression key" };
      }
      const col = relCols.get(colName);
      if (col === undefined) {
        return { safe: false, detail: `column "${colName}" metadata unavailable` };
      }
      if (idx.hashOpsSupported === undefined && !isSyntheticallyHashableColumn(col, enumTypes)) {
        return {
          safe: false,
          detail: `hash index column "${colName}" (${col.pgType}) lacks proven PostgreSQL runtime hash support`,
        };
      }
    }
    return { safe: true };
  }
  const maxSafeIndexBytes = resolveMaxSafeBtreeIndexTupleBytes(blockSize);
  // Start with `IndexTupleData` (8B) + conservative null bitmap (`MAXALIGN(ceil(n/8))`).
  let totalBytes = 8 + alignUpBytes(Math.ceil(allCols.length / 8), 8);
  for (const colName of allCols) {
    if (colName === "") {
      return { safe: false, detail: "index contains an expression key" };
    }
    const col = relCols.get(colName);
    if (col === undefined) {
      return { safe: false, detail: `column "${colName}" metadata unavailable` };
    }
    const maxBytes = boundedColumnMaxBytes(col, enumTypes);
    if (maxBytes === undefined) {
      return {
        safe: false,
        detail: `indexed/INCLUDE column "${colName}" (${col.pgType}) is unbounded and can exceed PostgreSQL index tuple limits on existing writes`,
      };
    }
    const align = resolveColumnAlignmentBytes(col);
    totalBytes = alignUpBytes(totalBytes, align) + maxBytes;
    const alignedTotal = alignUpBytes(totalBytes, 8);
    if (alignedTotal > maxSafeIndexBytes) {
      return {
        safe: false,
        detail: `combined worst-case index tuple size (${alignedTotal} bytes) exceeds safe B-tree bound (${maxSafeIndexBytes} bytes for block_size=${blockSize ?? DEFAULT_PG_BLOCK_SIZE_BYTES})`,
      };
    }
  }
  return { safe: true };
}
