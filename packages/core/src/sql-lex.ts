/**
 * Core invariant: Pure, zero-dependency PostgreSQL SQL segment lexer splitting
 * SQL text into code, comment, single-quoted / `E''` string, dollar-quoted,
 * and double-quoted identifier segments. Fails closed with
 * `PGCANON_SQL_FRAGMENT_UNBALANCED` on any unterminated delimiter.
 */

import { PgCanonInvariantError } from "./errors.js";

export type SqlSegmentKind = "code" | "comment" | "string" | "dollar" | "quotedIdent";

export interface SqlSegment {
  readonly kind: SqlSegmentKind;
  readonly text: string;
}

export interface LexSqlOptions {
  /**
   * When `false`, ordinary `'...'` string literals honor backslash escapes
   * (`\'`, `\\`) matching PostgreSQL `standard_conforming_strings = off`.
   * Defaults to `true` (PostgreSQL default).
   */
  readonly standardConformingStrings?: boolean | undefined;
}

function unbalanced(message: string): PgCanonInvariantError {
  return new PgCanonInvariantError("PGCANON_SQL_FRAGMENT_UNBALANCED", message);
}

/** Matches PostgreSQL `scan.l` `ident_start` (`[A-Za-z\200-\377_]`). */
function isIdentStart(ch: string | undefined): boolean {
  if (ch === undefined) return false;
  const code = ch.charCodeAt(0);
  return (
    code >= 0x80 ||
    (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x61 && code <= 0x7a) ||
    code === 0x5f
  );
}

/** Matches PostgreSQL `scan.l` `ident_cont` (`[A-Za-z\200-\377_0-9$]`). */
function isIdentChar(ch: string | undefined): boolean {
  if (ch === undefined) return false;
  const code = ch.charCodeAt(0);
  return (
    code >= 0x80 ||
    (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x61 && code <= 0x7a) ||
    (code >= 0x30 && code <= 0x39) ||
    code === 0x5f ||
    code === 0x24
  );
}

/**
 * Splits SQL text into code, comment, single-quoted / `E''` string,
 * dollar-quoted, and double-quoted identifier segments. Throws
 * `PGCANON_SQL_FRAGMENT_UNBALANCED` on any unterminated delimiter.
 */
export function lexSqlSegments(sql: string, options?: LexSqlOptions): readonly SqlSegment[] {
  const standardStrings = options?.standardConformingStrings ?? true;
  const out: SqlSegment[] = [];
  let code = "";
  let i = 0;
  const flushCode = (): void => {
    if (code !== "") out.push({ kind: "code", text: code });
    code = "";
  };

  while (i < sql.length) {
    const ch = sql[i];
    const next = sql[i + 1];

    if (ch === "-" && next === "-") {
      const start = i;
      i += 2;
      while (i < sql.length && sql[i] !== "\n" && sql[i] !== "\r") i += 1;
      flushCode();
      out.push({ kind: "comment", text: sql.slice(start, i) });
      continue;
    }

    if (ch === "/" && next === "*") {
      const start = i;
      let depth = 1;
      i += 2;
      while (i < sql.length && depth > 0) {
        if (sql[i] === "/" && sql[i + 1] === "*") {
          depth += 1;
          i += 2;
        } else if (sql[i] === "*" && sql[i + 1] === "/") {
          depth -= 1;
          i += 2;
        } else {
          i += 1;
        }
      }
      if (depth !== 0) throw unbalanced("Unclosed block comment /* ... */ in SQL text");
      flushCode();
      out.push({ kind: "comment", text: sql.slice(start, i) });
      continue;
    }

    if (ch === "'") {
      // `E'...'` escape strings (and all ordinary strings when standard_conforming_strings=off)
      // honor backslash escapes; standard strings only honor `''`.
      const prev = code[code.length - 1];
      const prevPrev = code[code.length - 2];
      const escapeString =
        !standardStrings || ((prev === "E" || prev === "e") && !isIdentChar(prevPrev));
      const start = i;
      i += 1;
      let closed = false;
      while (i < sql.length) {
        const c = sql[i];
        if (escapeString && c === "\\") {
          i += 2;
          continue;
        }
        if (c === "'") {
          if (sql[i + 1] === "'") {
            i += 2;
            continue;
          }
          i += 1;
          closed = true;
          break;
        }
        i += 1;
      }
      if (!closed) throw unbalanced("Unclosed single-quoted literal in SQL text");
      flushCode();
      out.push({ kind: "string", text: sql.slice(start, i) });
      continue;
    }

    if (ch === '"') {
      const start = i;
      i += 1;
      let closed = false;
      while (i < sql.length) {
        if (sql[i] === '"') {
          if (sql[i + 1] === '"') {
            i += 2;
            continue;
          }
          i += 1;
          closed = true;
          break;
        }
        i += 1;
      }
      if (!closed) throw unbalanced("Unclosed double-quoted identifier in SQL text");
      flushCode();
      out.push({ kind: "quotedIdent", text: sql.slice(start, i) });
      continue;
    }

    // Dollar-quoted string `$tag$...$tag$` (matching PostgreSQL `scan.l` `dolq_start`/`dolq_cont`
    // including UTF-8 non-ASCII identifier bytes >= 0x80, while distinguished from positional
    // `$1` and identifiers containing `$` such as `ä$a$`).
    if (ch === "$" && !isIdentChar(code[code.length - 1])) {
      let tagEnd = -1;
      if (sql[i + 1] === "$") {
        tagEnd = i + 2;
      } else if (isIdentStart(sql[i + 1])) {
        let j = i + 2;
        while (j < sql.length && isIdentChar(sql[j]) && sql[j] !== "$") {
          j += 1;
        }
        if (sql[j] === "$") {
          tagEnd = j + 1;
        }
      }
      if (tagEnd !== -1) {
        const tag = sql.slice(i, tagEnd);
        const endIdx = sql.indexOf(tag, tagEnd);
        if (endIdx === -1) throw unbalanced(`Unclosed dollar-quoted string ${tag} in SQL text`);
        flushCode();
        out.push({ kind: "dollar", text: sql.slice(i, endIdx + tag.length) });
        i = endIdx + tag.length;
        continue;
      }
    }

    code += ch;
    i += 1;
  }
  flushCode();
  return out;
}

const SQL_CODE_TOKEN_RE = /[A-Za-z_\u0080-\uffff][A-Za-z0-9_$\u0080-\uffff]*|[;()]/g;
const NON_TX_DIRECTIVE_RE = /--\s*pgcanon:\s*non-transactional\b/i;
const REINDEX_TARGETS = new Set(["INDEX", "TABLE", "SCHEMA", "DATABASE", "SYSTEM"]);
const PG_FALSE_LITERALS = new Set(["FALSE", "OFF", "0"]);
/**
 * PostgreSQL's `scan.l` defines SQL whitespace strictly as ASCII `[ \t\n\r\f\v]`;
 * bytes >= 0x80 (including U+00A0 NBSP) are valid unquoted identifier characters.
 * Never use JS `String.prototype.trim()` on SQL slices, which strips `\u00a0` etc.
 */
const PG_ASCII_WS_EDGE_RE = /^[ \t\n\r\f\v]+|[ \t\n\r\f\v]+$/g;
function trimPgAsciiWhitespace(sql: string): string {
  return sql.replace(PG_ASCII_WS_EDGE_RE, "");
}

/**
 * Splits a SQL script into individual top-level statements using
 * `lexSqlSegments`, preserving dollar-quoted blocks (`DO $$ ... $$`),
 * single-quoted strings, comments (including Drizzle Kit `--> statement-breakpoint`),
 * and SQL-standard `BEGIN ATOMIC ... END` routine bodies (tracking PostgreSQL's
 * `BEGIN ATOMIC (stmt ';')* END` statement-start boundary so mid-statement `END`
 * tokens such as `SELECT 1 AS end;` or `CASE ... END` never prematurely close
 * the body). Empty or comment-only segments are omitted.
 */
export function splitTopLevelSqlStatements(sql: string): readonly string[] {
  const segments = lexSqlSegments(sql);
  const statements: string[] = [];
  let buf = "";
  let hasCode = false;
  let atomicDepth = 0;
  let parenDepth = 0;
  let atAtomicStmtStart = false;
  let pendingBegin = false;
  let prevTokenUpper = "";
  let prevCodeNonWsChar = "";

  const flushStmt = (): void => {
    const trimmed = trimPgAsciiWhitespace(buf);
    if (hasCode && trimmed.length > 0) {
      statements.push(trimmed);
    }
    buf = "";
    hasCode = false;
    atAtomicStmtStart = false;
    pendingBegin = false;
    prevTokenUpper = "";
    prevCodeNonWsChar = "";
  };

  for (const seg of segments) {
    if (seg.kind !== "code") {
      buf += seg.text;
      if (seg.kind !== "comment") {
        hasCode = true;
        pendingBegin = false;
        atAtomicStmtStart = false;
        prevTokenUpper = "";
        prevCodeNonWsChar = seg.text[seg.text.length - 1] ?? "";
      }
      continue;
    }

    const text = seg.text;
    let lastIdx = 0;
    for (const match of text.matchAll(SQL_CODE_TOKEN_RE)) {
      const idx = match.index ?? 0;
      const tok = match[0];
      const between = text.slice(lastIdx, idx);
      const trimmedBetween = trimPgAsciiWhitespace(between);
      if (trimmedBetween.length > 0) {
        hasCode = true;
        pendingBegin = false;
        atAtomicStmtStart = false;
        prevTokenUpper = "";
        prevCodeNonWsChar = trimmedBetween[trimmedBetween.length - 1] ?? "";
      }
      buf += between;

      if (tok === "(") {
        parenDepth += 1;
        pendingBegin = false;
        atAtomicStmtStart = false;
        prevTokenUpper = "";
        prevCodeNonWsChar = "(";
        buf += "(";
        hasCode = true;
      } else if (tok === ")") {
        if (parenDepth === 0) {
          throw unbalanced("Unmatched closing parenthesis ')' in SQL text");
        }
        parenDepth -= 1;
        pendingBegin = false;
        atAtomicStmtStart = false;
        prevTokenUpper = "";
        prevCodeNonWsChar = ")";
        buf += ")";
        hasCode = true;
      } else if (tok === ";") {
        pendingBegin = false;
        if (atomicDepth === 0 && parenDepth === 0) {
          flushStmt();
        } else {
          buf += ";";
          hasCode = true;
          if (atomicDepth > 0 && parenDepth === 0) {
            atAtomicStmtStart = true;
          }
          prevTokenUpper = ";";
          prevCodeNonWsChar = ";";
        }
      } else {
        const upper = tok.toUpperCase();
        if (
          parenDepth === 0 &&
          upper === "BEGIN" &&
          prevCodeNonWsChar !== "." &&
          prevTokenUpper !== "AS"
        ) {
          pendingBegin = true;
          atAtomicStmtStart = false;
        } else if (parenDepth === 0 && upper === "ATOMIC" && pendingBegin) {
          atomicDepth += 1;
          pendingBegin = false;
          atAtomicStmtStart = true;
        } else {
          pendingBegin = false;
          if (atomicDepth > 0 && parenDepth === 0 && atAtomicStmtStart && upper === "END") {
            atomicDepth -= 1;
          }
          atAtomicStmtStart = false;
        }
        prevTokenUpper = upper;
        prevCodeNonWsChar = tok[tok.length - 1] ?? "";
        buf += tok;
        hasCode = true;
      }
      lastIdx = idx + tok.length;
    }

    const tail = text.slice(lastIdx);
    const trimmedTail = trimPgAsciiWhitespace(tail);
    if (trimmedTail.length > 0) {
      hasCode = true;
      pendingBegin = false;
      atAtomicStmtStart = false;
      prevTokenUpper = "";
      prevCodeNonWsChar = trimmedTail[trimmedTail.length - 1] ?? "";
    }
    buf += tail;
  }

  if (parenDepth > 0) {
    throw unbalanced("Unclosed '(' in SQL text");
  }
  if (atomicDepth > 0) {
    throw unbalanced("Unclosed BEGIN ATOMIC ... END block in SQL text");
  }

  flushStmt();
  return statements;
}

export type SqlStatementTokenKind = "word" | "ident" | "string" | "punct";

export interface SqlStatementToken {
  readonly kind: SqlStatementTokenKind;
  readonly raw: string;
  readonly upper: string;
}

const PG_CODE_TOKEN_RE = /[Uu]&|[\x80-\uFFFFA-Za-z_][\x80-\uFFFFA-Za-z0-9_$]*|\d+|[().,]/g;

/**
 * Unified PostgreSQL-faithful statement-head tokenizer backed by `lexSqlSegments`.
 * Preserves double-quoted identifiers (including `U&"..."`), UTF-8 unquoted
 * identifiers (`[\x80-\uFFFFA-Za-z_]`), punctuation, and short single-quoted
 * boolean literals (e.g. `REINDEX (CONCURRENTLY 'false')`).
 */
export function lexSqlStatementTokens(stmt: string, limit = 64): SqlStatementToken[] {
  const out: SqlStatementToken[] = [];
  const segs = lexSqlSegments(stmt);
  for (let i = 0; i < segs.length; i += 1) {
    if (out.length >= limit) break;
    const seg = segs[i];
    if (seg === undefined) continue;
    if (seg.kind === "quotedIdent") {
      out.push({ kind: "ident", raw: seg.text, upper: seg.text.toUpperCase() });
      continue;
    }
    if (seg.kind === "dollar") {
      const closeIdx = seg.text.indexOf("$", 1);
      const tagLen = closeIdx === -1 ? 0 : closeIdx + 1;
      const inner = trimPgAsciiWhitespace(seg.text.slice(tagLen, seg.text.length - tagLen));
      out.push({
        kind: "string",
        raw: inner.length <= 64 ? seg.text : "$$$$",
        upper: inner.length <= 64 ? inner.toUpperCase() : "",
      });
      continue;
    }
    if (seg.kind === "string") {
      const inner = trimPgAsciiWhitespace(seg.text.slice(1, -1).replaceAll("''", "'"));
      out.push({
        kind: "string",
        raw: inner.length <= 64 ? seg.text : "''",
        upper: inner.length <= 64 ? inner.toUpperCase() : "",
      });
      continue;
    }
    if (seg.kind !== "code") continue;
    const matches = [...seg.text.matchAll(PG_CODE_TOKEN_RE)];
    for (let mIdx = 0; mIdx < matches.length; mIdx += 1) {
      if (out.length >= limit) break;
      const m = matches[mIdx];
      if (m === undefined) continue;
      const raw = m[0];
      // Merge PostgreSQL Unicode quoted identifier prefix `U&` directly adjacent to `"..."`
      if (
        (raw === "U&" || raw === "u&") &&
        mIdx === matches.length - 1 &&
        m.index !== undefined &&
        m.index + raw.length === seg.text.length &&
        segs[i + 1]?.kind === "quotedIdent"
      ) {
        const quoted = segs[i + 1]?.text ?? "";
        out.push({
          kind: "ident",
          raw: `${raw}${quoted}`,
          upper: `${raw}${quoted}`.toUpperCase(),
        });
        i += 1;
        continue;
      }
      out.push({
        kind: raw === "(" || raw === ")" || raw === "." || raw === "," ? "punct" : "word",
        raw,
        upper: raw.toUpperCase(),
      });
    }
  }
  return out;
}

function readQualifiedTarget(
  tokens: readonly SqlStatementToken[],
  startIdx: number,
):
  | { readonly target: string; readonly isQualified: boolean; readonly nextIdx: number }
  | undefined {
  const first = tokens[startIdx];
  if (first === undefined || (first.kind !== "word" && first.kind !== "ident")) return undefined;
  let target = first.raw;
  let isQualified = false;
  let idx = startIdx + 1;
  while (tokens[idx]?.kind === "punct" && tokens[idx]?.raw === ".") {
    const next = tokens[idx + 1];
    if (next === undefined || (next.kind !== "word" && next.kind !== "ident")) break;
    target += `.${next.raw}`;
    isQualified = true;
    idx += 2;
  }
  return { target, isQualified, nextIdx: idx };
}

function skipBalancedParenOptions(tokens: readonly SqlStatementToken[], startIdx: number): number {
  let idx = startIdx;
  if (tokens[idx]?.kind === "punct" && tokens[idx]?.raw === "(") {
    let depth = 1;
    idx += 1;
    while (idx < tokens.length && depth > 0) {
      if (tokens[idx]?.kind === "punct" && tokens[idx]?.raw === "(") depth += 1;
      else if (tokens[idx]?.kind === "punct" && tokens[idx]?.raw === ")") depth -= 1;
      idx += 1;
    }
  }
  return idx;
}

function canonicalizeTargetForComparison(target: string): string {
  // Normalize unquoted segments to lowercase while keeping quoted identifier spelling intact.
  const parts: string[] = [];
  let cur = "";
  let inQuote = false;
  for (let i = 0; i < target.length; i += 1) {
    const ch = target[i];
    if (ch === '"') {
      if (inQuote && target[i + 1] === '"') {
        cur += '""';
        i += 1;
      } else {
        inQuote = !inQuote;
        cur += ch;
      }
    } else if (ch === "." && !inQuote) {
      parts.push(cur);
      cur = "";
    } else {
      cur += ch;
    }
  }
  if (cur.length > 0) parts.push(cur);
  return parts
    .map((p) => {
      if (p.startsWith('"') && p.endsWith('"') && p.length >= 2) {
        return p.slice(1, -1).replaceAll('""', '"');
      }
      return p.toLowerCase();
    })
    .join(".");
}

function statementRequiresNonTransactionalExecution(stmt: string): boolean {
  const tokens = lexSqlStatementTokens(stmt, 48);
  const t0 = tokens[0];
  const t1 = tokens[1];
  const t2 = tokens[2];
  const t3 = tokens[3];
  if (t0 === undefined || t0.kind !== "word") return false;
  if (t0.upper === "VACUUM") return true;
  if (t0.upper === "CLUSTER") {
    // Bare `CLUSTER`, `CLUSTER VERBOSE`, or `CLUSTER (options)` (without a target table)
    // always clusters all tables in the database and cannot run inside a transaction block.
    // Targeted `CLUSTER [VERBOSE] [(opts)] table_name` (including double-quoted identifiers
    // like `CLUSTER "items"`) is NOT unconditionally non-transactional.
    let idx = skipBalancedParenOptions(tokens, 1);
    if (tokens[idx]?.kind === "word" && tokens[idx]?.upper === "VERBOSE") {
      idx += 1;
    }
    return tokens[idx] === undefined;
  }
  if (t0.upper === "ALTER" && t1?.kind === "word" && t1.upper === "SYSTEM") return true;
  if (t0.upper === "DISCARD" && t1?.kind === "word" && t1.upper === "ALL") return true;
  if (
    (t0.upper === "CREATE" || t0.upper === "DROP") &&
    t1?.kind === "word" &&
    (t1.upper === "DATABASE" || t1.upper === "TABLESPACE")
  ) {
    return true;
  }
  if (t0.upper === "CREATE") {
    if (
      t1?.kind === "word" &&
      t1.upper === "INDEX" &&
      t2?.kind === "word" &&
      t2.upper === "CONCURRENTLY"
    ) {
      return true;
    }
    if (
      t1?.kind === "word" &&
      t1.upper === "UNIQUE" &&
      t2?.kind === "word" &&
      t2.upper === "INDEX" &&
      t3?.kind === "word" &&
      t3.upper === "CONCURRENTLY"
    ) {
      return true;
    }
  }
  if (
    t0.upper === "DROP" &&
    t1?.kind === "word" &&
    t1.upper === "INDEX" &&
    t2?.kind === "word" &&
    t2.upper === "CONCURRENTLY"
  ) {
    return true;
  }
  if (t0.upper === "ALTER" && t1?.kind === "word" && t1.upper === "TABLE") {
    // Scan every `DETACH` occurrence so tables literally named `detach`
    // (e.g. `ALTER TABLE detach DETACH PARTITION p1 CONCURRENTLY`) are classified accurately.
    for (let i = 2; i < tokens.length; i += 1) {
      if (
        tokens[i]?.kind === "word" &&
        tokens[i]?.upper === "DETACH" &&
        tokens[i + 1]?.kind === "word" &&
        tokens[i + 1]?.upper === "PARTITION"
      ) {
        for (let j = i + 2; j < tokens.length; j += 1) {
          if (tokens[j]?.kind === "word" && tokens[j]?.upper === "CONCURRENTLY") {
            return true;
          }
        }
      }
    }
  }
  if (t0.upper === "REINDEX") {
    let idx = 1;
    if (tokens[idx]?.kind === "punct" && tokens[idx]?.raw === "(") {
      let depth = 1;
      let atOptionName = true;
      idx += 1;
      while (idx < tokens.length && depth > 0) {
        if (tokens[idx]?.kind === "punct" && tokens[idx]?.raw === "(") {
          depth += 1;
          atOptionName = false;
        } else if (tokens[idx]?.kind === "punct" && tokens[idx]?.raw === ")") {
          depth -= 1;
          atOptionName = false;
        } else if (depth === 1 && tokens[idx]?.kind === "punct" && tokens[idx]?.raw === ",") {
          atOptionName = true;
        } else if (
          depth === 1 &&
          atOptionName &&
          tokens[idx]?.kind === "word" &&
          tokens[idx]?.upper === "CONCURRENTLY"
        ) {
          atOptionName = false;
          const optVal = tokens[idx + 1]?.upper;
          if (optVal !== undefined && PG_FALSE_LITERALS.has(optVal)) {
            idx += 2;
            continue;
          }
          return true;
        } else {
          atOptionName = false;
        }
        idx += 1;
      }
    }
    const target = tokens[idx];
    if (
      target?.kind === "word" &&
      (target.upper === "SCHEMA" || target.upper === "DATABASE" || target.upper === "SYSTEM")
    ) {
      return true;
    }
    if (
      target?.kind === "word" &&
      REINDEX_TARGETS.has(target.upper) &&
      tokens[idx + 1]?.kind === "word" &&
      tokens[idx + 1]?.upper === "CONCURRENTLY"
    ) {
      return true;
    }
  }
  return false;
}

const ADVISORY_LOCK_FN_RE = /\bpg_(?:try_)?advisory_(?:xact_)?lock(?:_shared)?\b/i;

export interface CatalogDependentNonTxTarget {
  readonly target: string;
  readonly isQualified: boolean;
  readonly statementIndex: number;
}

export interface CreatedPartitionedRelation {
  readonly schema: string | null;
  readonly name: string;
  readonly statementIndex: number;
}

export interface MigrationExecutionPlan {
  readonly statements: readonly string[];
  readonly hasNonTxDirective: boolean;
  readonly hasExplicitTxControl: boolean;
  readonly hasPreparedTxControl: boolean;
  readonly hasTransactionScopedOrAdvisorySql: boolean;
  readonly hasUnconditionalNonTx: boolean;
  readonly setsSearchPath: boolean;
  readonly catalogDependentTargets: readonly CatalogDependentNonTxTarget[];
  readonly createdPartitionedRelations: readonly CreatedPartitionedRelation[];
  readonly hasSameScriptPartitionedUtility: boolean;
}

export interface ParsedRelationIdentity {
  readonly schema: string | null;
  readonly name: string;
}

export function parseCanonicalRelationIdentity(target: string): ParsedRelationIdentity {
  const parts: string[] = [];
  let cur = "";
  let inQuote = false;
  for (let i = 0; i < target.length; i += 1) {
    const ch = target[i];
    if (ch === '"') {
      if (inQuote && target[i + 1] === '"') {
        cur += '""';
        i += 1;
      } else {
        inQuote = !inQuote;
        cur += ch;
      }
    } else if (ch === "." && !inQuote) {
      parts.push(cur);
      cur = "";
    } else {
      cur += ch;
    }
  }
  if (cur.length > 0) parts.push(cur);
  const normParts = parts.map((p) => {
    if (p.startsWith('"') && p.endsWith('"') && p.length >= 2) {
      return p.slice(1, -1).replaceAll('""', '"');
    }
    return p.toLowerCase();
  });
  if (normParts.length >= 2) {
    return {
      schema: normParts[normParts.length - 2] ?? null,
      name: normParts[normParts.length - 1] ?? "",
    };
  }
  return { schema: null, name: normParts[0] ?? "" };
}

function inspectSetConfigCallsInStatement(stmt: string): {
  readonly setsSearchPath: boolean;
  readonly hasLocalSetConfig: boolean;
} {
  // Fast precheck before scanning all tokens in a statement.
  if (!/\bset_config\b/i.test(stmt)) {
    return { setsSearchPath: false, hasLocalSetConfig: false };
  }
  let setsSearchPath = false;
  let hasLocalSetConfig = false;
  const tokens = lexSqlStatementTokens(stmt, Number.MAX_SAFE_INTEGER);
  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i];
    if (
      ((tok?.kind === "word" && tok.upper === "SET_CONFIG") ||
        (tok?.kind === "ident" && canonicalizeTargetForComparison(tok.raw) === "set_config")) &&
      tokens[i + 1]?.kind === "punct" &&
      tokens[i + 1]?.raw === "("
    ) {
      // Collect top-level comma-separated argument token slices inside `set_config(...)`.
      const argSlices: SqlStatementToken[][] = [[]];
      let depth = 1;
      let j = i + 2;
      while (j < tokens.length && depth > 0) {
        const cur = tokens[j];
        if (cur === undefined) break;
        if (cur.kind === "punct" && cur.raw === "(") {
          depth += 1;
          argSlices[argSlices.length - 1]?.push(cur);
        } else if (cur.kind === "punct" && cur.raw === ")") {
          depth -= 1;
          if (depth > 0) {
            argSlices[argSlices.length - 1]?.push(cur);
          }
        } else if (depth === 1 && cur.kind === "punct" && cur.raw === ",") {
          argSlices.push([]);
        } else {
          argSlices[argSlices.length - 1]?.push(cur);
        }
        j += 1;
      }
      const arg0 = argSlices[0] ?? [];
      if (arg0.length === 1 && arg0[0]?.kind === "string") {
        if (arg0[0].upper === "SEARCH_PATH") {
          setsSearchPath = true;
        }
      } else {
        // Dynamic/non-literal parameter name: conservatively treat as possibly modifying search_path.
        setsSearchPath = true;
      }
      const arg2 = argSlices[2] ?? [];
      const isProvablySessionWide =
        arg2.length === 1 &&
        (arg2[0]?.kind === "word" || arg2[0]?.kind === "string") &&
        PG_FALSE_LITERALS.has(arg2[0].upper);
      if (!isProvablySessionWide) {
        // Transaction-local (`is_local = true`) or dynamically-scoped `set_config` depends on
        // remaining inside the enclosing transaction block.
        hasLocalSetConfig = true;
      }
    }
  }
  return { setsSearchPath, hasLocalSetConfig };
}

function extractCreatedPartitionedTableTarget(stmt: string): string | undefined {
  // Fast head check (first 16 tokens) before running an unbounded scan on wide CREATE TABLEs.
  const head = lexSqlStatementTokens(stmt, 16);
  let idx = 0;
  if (head[idx]?.kind !== "word" || head[idx]?.upper !== "CREATE") return undefined;
  idx += 1;
  while (
    head[idx]?.kind === "word" &&
    (head[idx]?.upper === "GLOBAL" ||
      head[idx]?.upper === "LOCAL" ||
      head[idx]?.upper === "TEMP" ||
      head[idx]?.upper === "TEMPORARY" ||
      head[idx]?.upper === "UNLOGGED")
  ) {
    idx += 1;
  }
  if (head[idx]?.kind !== "word" || head[idx]?.upper !== "TABLE") return undefined;
  idx += 1;
  if (
    head[idx]?.kind === "word" &&
    head[idx]?.upper === "IF" &&
    head[idx + 1]?.kind === "word" &&
    head[idx + 1]?.upper === "NOT" &&
    head[idx + 2]?.kind === "word" &&
    head[idx + 2]?.upper === "EXISTS"
  ) {
    idx += 3;
  }
  const headTarget = readQualifiedTarget(head, idx);
  if (headTarget === undefined) return undefined;

  // Complete unbounded structured scan so wide tables (200+ columns) are never truncated.
  const tokens = lexSqlStatementTokens(stmt, Number.MAX_SAFE_INTEGER);
  let depth = 0;
  for (let i = headTarget.nextIdx; i < tokens.length; i += 1) {
    const tok = tokens[i];
    if (tok === undefined) continue;
    if (tok.kind === "punct" && tok.raw === "(") depth += 1;
    else if (tok.kind === "punct" && tok.raw === ")") depth = Math.max(0, depth - 1);
    else if (
      depth === 0 &&
      tok.kind === "word" &&
      tok.upper === "PARTITION" &&
      tokens[i + 1]?.kind === "word" &&
      tokens[i + 1]?.upper === "BY"
    ) {
      return headTarget.target;
    }
  }
  return undefined;
}

function extractCatalogDependentTargetFromStatement(
  stmt: string,
): { readonly target: string; readonly isQualified: boolean } | undefined {
  const tokens = lexSqlStatementTokens(stmt, 64);
  const t0 = tokens[0];
  if (t0 === undefined || t0.kind !== "word") return undefined;

  if (t0.upper === "REINDEX") {
    let idx = skipBalancedParenOptions(tokens, 1);
    const kindTok = tokens[idx];
    if (kindTok?.kind !== "word" || (kindTok.upper !== "TABLE" && kindTok.upper !== "INDEX")) {
      return undefined;
    }
    idx += 1;
    if (tokens[idx]?.kind === "word" && tokens[idx]?.upper === "CONCURRENTLY") {
      idx += 1;
    }
    const parsed = readQualifiedTarget(tokens, idx);
    return parsed !== undefined
      ? { target: parsed.target, isQualified: parsed.isQualified }
      : undefined;
  }

  if (t0.upper === "CLUSTER") {
    let idx = skipBalancedParenOptions(tokens, 1);
    if (tokens[idx]?.kind === "word" && tokens[idx]?.upper === "VERBOSE") {
      idx += 1;
    }
    const first = readQualifiedTarget(tokens, idx);
    if (first === undefined) return undefined;
    // Legacy PG syntax: `CLUSTER index_name ON table_name`
    if (tokens[first.nextIdx]?.kind === "word" && tokens[first.nextIdx]?.upper === "ON") {
      const onTable = readQualifiedTarget(tokens, first.nextIdx + 1);
      return onTable !== undefined
        ? { target: onTable.target, isQualified: onTable.isQualified }
        : undefined;
    }
    return { target: first.target, isQualified: first.isQualified };
  }

  return undefined;
}

/**
 * Classifies an entire SQL migration script ONCE before statement 0 using a
 * single PostgreSQL-faithful statement tokenizer (`lexSqlStatementTokens`).
 */
export function planMigrationStatements(sql: string): MigrationExecutionPlan {
  let hasNonTxDirective = false;
  for (const seg of lexSqlSegments(sql)) {
    if (seg.kind === "comment" && NON_TX_DIRECTIVE_RE.test(seg.text)) {
      hasNonTxDirective = true;
      break;
    }
  }
  const statements = splitTopLevelSqlStatements(sql);
  let hasExplicitTxControl = false;
  let hasPreparedTxControl = false;
  let hasTransactionScopedOrAdvisorySql = false;
  let hasUnconditionalNonTx = false;
  let setsSearchPath = false;
  const createdPartitionedQualified = new Set<string>();
  const createdPartitionedUnqualified = new Set<string>();
  const createdPartitionedRelations: CreatedPartitionedRelation[] = [];
  const catalogDependentTargets: CatalogDependentNonTxTarget[] = [];
  let hasSameScriptPartitionedUtility = false;

  for (let i = 0; i < statements.length; i += 1) {
    const stmt = statements[i];
    if (stmt === undefined) continue;

    for (const seg of lexSqlSegments(stmt)) {
      if (seg.kind !== "code") continue;
      if (ADVISORY_LOCK_FN_RE.test(seg.text)) {
        hasTransactionScopedOrAdvisorySql = true;
      }
    }
    const setCfg = inspectSetConfigCallsInStatement(stmt);
    if (setCfg.setsSearchPath) {
      setsSearchPath = true;
    }
    if (setCfg.hasLocalSetConfig) {
      hasTransactionScopedOrAdvisorySql = true;
    }

    const tokens = lexSqlStatementTokens(stmt, 16);
    const t0 = tokens[0];
    const t1 = tokens[1];
    const t2 = tokens[2];
    const w0 = t0?.kind === "word" ? t0.upper : undefined;
    const w1 = t1?.kind === "word" ? t1.upper : undefined;

    if (
      (w0 === "PREPARE" && w1 === "TRANSACTION") ||
      ((w0 === "COMMIT" || w0 === "ROLLBACK") && w1 === "PREPARED")
    ) {
      hasPreparedTxControl = true;
      hasExplicitTxControl = true;
      hasTransactionScopedOrAdvisorySql = true;
    } else if (
      w0 === "BEGIN" ||
      w0 === "COMMIT" ||
      w0 === "END" ||
      w0 === "ROLLBACK" ||
      w0 === "ABORT" ||
      (w0 === "START" && w1 === "TRANSACTION")
    ) {
      hasExplicitTxControl = true;
      hasTransactionScopedOrAdvisorySql = true;
    } else if (
      w0 === "LOCK" ||
      w0 === "DECLARE" ||
      w0 === "FETCH" ||
      w0 === "MOVE" ||
      w0 === "CLOSE" ||
      (w0 === "SET" && (w1 === "LOCAL" || w1 === "TRANSACTION" || w1 === "CONSTRAINTS"))
    ) {
      hasTransactionScopedOrAdvisorySql = true;
    }

    if (w0 === "SET") {
      const paramTok = w1 === "SESSION" || w1 === "LOCAL" ? t2 : t1;
      const paramCanon =
        paramTok !== undefined ? canonicalizeTargetForComparison(paramTok.raw) : undefined;
      if (paramCanon === "search_path") {
        setsSearchPath = true;
      }
    } else if (w0 === "RESET") {
      const paramCanon = t1 !== undefined ? canonicalizeTargetForComparison(t1.raw) : undefined;
      if (paramCanon === "search_path" || w1 === "ALL") {
        setsSearchPath = true;
      }
    }

    if (statementRequiresNonTransactionalExecution(stmt)) {
      hasUnconditionalNonTx = true;
    }

    const createdPart = extractCreatedPartitionedTableTarget(stmt);
    if (createdPart !== undefined) {
      const parsedCreated = parseCanonicalRelationIdentity(createdPart);
      createdPartitionedRelations.push({
        schema: parsedCreated.schema,
        name: parsedCreated.name,
        statementIndex: i,
      });
      if (parsedCreated.schema !== null) {
        createdPartitionedQualified.add(`${parsedCreated.schema}\0${parsedCreated.name}`);
      } else {
        createdPartitionedUnqualified.add(parsedCreated.name);
      }
    }

    const depTarget = extractCatalogDependentTargetFromStatement(stmt);
    if (depTarget !== undefined) {
      catalogDependentTargets.push({
        target: depTarget.target,
        isQualified: depTarget.isQualified,
        statementIndex: i,
      });
      const parsedTarget = parseCanonicalRelationIdentity(depTarget.target);
      // Never conflate two differently qualified schemas (e.g. `a.items` vs `b.items`):
      // schema-qualified targets match ONLY the exact same schema + name, while unqualified
      // targets match unqualified creations only when `search_path` has not been mutated.
      if (parsedTarget.schema !== null) {
        if (createdPartitionedQualified.has(`${parsedTarget.schema}\0${parsedTarget.name}`)) {
          hasSameScriptPartitionedUtility = true;
        }
      } else if (!setsSearchPath && createdPartitionedUnqualified.has(parsedTarget.name)) {
        hasSameScriptPartitionedUtility = true;
      }
    }
  }

  return {
    statements,
    hasNonTxDirective,
    hasExplicitTxControl,
    hasPreparedTxControl,
    hasTransactionScopedOrAdvisorySql,
    hasUnconditionalNonTx,
    setsSearchPath,
    catalogDependentTargets,
    createdPartitionedRelations,
    hasSameScriptPartitionedUtility,
  };
}

/**
 * Scans `sql` at top-level semicolon boundaries (paren depth 0, outside quotes,
 * comments, and dollar-quoted bodies — without requiring `BEGIN ATOMIC` balance
 * so verbatim `"transactional"` scripts like `SELECT begin atomic` are preserved)
 * and returns `true` if any top-level statement begins with two-phase transaction
 * control keywords (`PREPARE TRANSACTION`, `COMMIT PREPARED`, `ROLLBACK PREPARED`).
 * Conservatively fails closed on `PREPARE TRANSACTION ...` (including any prepared
 * statement literally named `transaction`).
 */
export function containsPreparedTxControl(sql: string): boolean {
  if (!/\b(?:prepare|prepared)\b/i.test(sql)) {
    return false;
  }
  const segs = lexSqlSegments(sql);
  let parenDepth = 0;
  let stmtHeadWords: string[] = [];
  let seenNonWordStart = false;
  const checkHead = (): boolean => {
    const w0 = stmtHeadWords[0];
    const w1 = stmtHeadWords[1];
    return (
      (w0 === "PREPARE" && w1 === "TRANSACTION") ||
      ((w0 === "COMMIT" || w0 === "ROLLBACK") && w1 === "PREPARED")
    );
  };
  const resetStmt = (): void => {
    stmtHeadWords = [];
    seenNonWordStart = false;
  };
  for (const seg of segs) {
    if (seg.kind === "comment") continue;
    if (seg.kind !== "code") {
      if (parenDepth === 0 && stmtHeadWords.length < 2) {
        seenNonWordStart = true;
      }
      continue;
    }
    const text = seg.text;
    let i = 0;
    while (i < text.length) {
      const ch = text[i];
      if (ch === "(") {
        parenDepth += 1;
        i += 1;
        continue;
      }
      if (ch === ")") {
        parenDepth = Math.max(0, parenDepth - 1);
        i += 1;
        continue;
      }
      if (ch === ";" && parenDepth === 0) {
        if (checkHead()) return true;
        resetStmt();
        i += 1;
        continue;
      }
      if (parenDepth === 0 && stmtHeadWords.length < 2 && !seenNonWordStart) {
        if (ch !== undefined && /\s/.test(ch)) {
          i += 1;
          continue;
        }
        const wordMatch = /^[A-Za-z_][A-Za-z0-9_$]*/.exec(text.slice(i));
        if (wordMatch !== null) {
          stmtHeadWords.push(wordMatch[0].toUpperCase());
          if (checkHead()) return true;
          i += wordMatch[0].length;
          continue;
        }
        seenNonWordStart = true;
      }
      i += 1;
    }
  }
  return checkHead();
}

/**
 * Classifies a SQL migration script for transaction-scoped / catalog-dependent
 * utility detection in `executeSqlMigrationStep`.
 */
export function analyzeMigrationRetrySafety(sql: string): {
  readonly hasCatalogDependentNonTxCandidate: boolean;
  readonly hasTransactionScopedOrAdvisorySql: boolean;
  readonly hasExplicitTxControl: boolean;
} {
  const plan = planMigrationStatements(sql);
  return {
    hasCatalogDependentNonTxCandidate: plan.catalogDependentTargets.length > 0,
    hasTransactionScopedOrAdvisorySql: plan.hasTransactionScopedOrAdvisorySql,
    hasExplicitTxControl: plan.hasExplicitTxControl,
  };
}

/**
 * Extracts target relation/index names from top-level catalog-dependent utility
 * commands (`REINDEX [(opts)] TABLE|INDEX <target>` and `CLUSTER [(opts)] <target>`).
 */
export function extractCatalogDependentNonTxTargets(sql: string): readonly string[] {
  const plan = planMigrationStatements(sql);
  return [...new Set(plan.catalogDependentTargets.map((t) => t.target))];
}

/**
 * Returns `true` if any top-level statement in `sql` begins with explicit SQL
 * transaction control (`BEGIN`, `START TRANSACTION`, `COMMIT`, `END`, `ROLLBACK`,
 * `ABORT`, or `PREPARE TRANSACTION`). Does not match `DO $$ BEGIN ... END $$`
 * or `CREATE FUNCTION ... BEGIN ATOMIC`.
 */
export function hasExplicitTransactionControl(sql: string): boolean {
  return analyzeMigrationRetrySafety(sql).hasExplicitTxControl;
}

/**
 * Returns true if the SQL script contains a top-level statement that PostgreSQL
 * forbids inside an implicit multi-statement transaction block (such as
 * `CREATE INDEX CONCURRENTLY`, `DROP INDEX CONCURRENTLY`, `REINDEX [(CONCURRENTLY)] ...`,
 * `VACUUM`, `ALTER SYSTEM`, `CREATE/DROP DATABASE|TABLESPACE`, or `DISCARD ALL`),
 * or carries an explicit `-- pgcanon: non-transactional` directive comment.
 * Identifiers/aliases inside other statements (e.g. `SELECT 1 AS vacuum`), string
 * literals, quoted identifiers, and dollar-quoted bodies do not trigger splitting.
 */
export function requiresNonTransactionalExecution(sql: string): boolean {
  const plan = planMigrationStatements(sql);
  return plan.hasNonTxDirective || plan.hasUnconditionalNonTx;
}
