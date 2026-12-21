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
    const trimmed = buf.trim();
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
      const trimmedBetween = between.trim();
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
    const trimmedTail = tail.trim();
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
    if (seg.kind === "string") {
      const inner = seg.text.slice(1, -1).replaceAll("''", "'").trim();
      if (inner.length > 0 && inner.length <= 8) {
        out.push({ kind: "string", raw: seg.text, upper: inner.toUpperCase() });
      }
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
      idx += 1;
      while (idx < tokens.length && depth > 0) {
        if (tokens[idx]?.kind === "punct" && tokens[idx]?.raw === "(") depth += 1;
        else if (tokens[idx]?.kind === "punct" && tokens[idx]?.raw === ")") depth -= 1;
        else if (tokens[idx]?.kind === "word" && tokens[idx]?.upper === "CONCURRENTLY") {
          const optVal = tokens[idx + 1]?.upper;
          if (optVal !== undefined && PG_FALSE_LITERALS.has(optVal)) {
            idx += 2;
            continue;
          }
          return true;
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
const SET_CONFIG_SEARCH_PATH_RE = /\bset_config\s*\(\s*'search_path'\s*,/i;

export interface CatalogDependentNonTxTarget {
  readonly target: string;
  readonly isQualified: boolean;
  readonly statementIndex: number;
}

export interface MigrationExecutionPlan {
  readonly statements: readonly string[];
  readonly hasExplicitTxControl: boolean;
  readonly hasTransactionScopedOrAdvisorySql: boolean;
  readonly hasUnconditionalNonTx: boolean;
  readonly setsSearchPath: boolean;
  readonly catalogDependentTargets: readonly CatalogDependentNonTxTarget[];
  readonly hasSameScriptPartitionedUtility: boolean;
}

function extractCreatedPartitionedTableTarget(stmt: string): string | undefined {
  // Fast check before scanning all tokens of a large CREATE TABLE statement.
  const tokens = lexSqlStatementTokens(stmt, 512);
  let idx = 0;
  if (tokens[idx]?.kind !== "word" || tokens[idx]?.upper !== "CREATE") return undefined;
  idx += 1;
  while (
    tokens[idx]?.kind === "word" &&
    (tokens[idx]?.upper === "GLOBAL" ||
      tokens[idx]?.upper === "LOCAL" ||
      tokens[idx]?.upper === "TEMP" ||
      tokens[idx]?.upper === "TEMPORARY" ||
      tokens[idx]?.upper === "UNLOGGED")
  ) {
    idx += 1;
  }
  if (tokens[idx]?.kind !== "word" || tokens[idx]?.upper !== "TABLE") return undefined;
  idx += 1;
  if (
    tokens[idx]?.kind === "word" &&
    tokens[idx]?.upper === "IF" &&
    tokens[idx + 1]?.kind === "word" &&
    tokens[idx + 1]?.upper === "NOT" &&
    tokens[idx + 2]?.kind === "word" &&
    tokens[idx + 2]?.upper === "EXISTS"
  ) {
    idx += 3;
  }
  const target = readQualifiedTarget(tokens, idx);
  if (target === undefined) return undefined;
  let depth = 0;
  for (let i = target.nextIdx; i < tokens.length; i += 1) {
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
      return target.target;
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
  const statements = splitTopLevelSqlStatements(sql);
  let hasExplicitTxControl = false;
  let hasTransactionScopedOrAdvisorySql = false;
  let hasUnconditionalNonTx = false;
  let setsSearchPath = false;
  const createdPartitioned = new Set<string>();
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
      if (SET_CONFIG_SEARCH_PATH_RE.test(seg.text)) {
        setsSearchPath = true;
      }
    }

    const tokens = lexSqlStatementTokens(stmt, 16);
    const t0 = tokens[0];
    const t1 = tokens[1];
    const t2 = tokens[2];
    const w0 = t0?.kind === "word" ? t0.upper : undefined;
    const w1 = t1?.kind === "word" ? t1.upper : undefined;

    if (
      w0 === "BEGIN" ||
      w0 === "COMMIT" ||
      w0 === "END" ||
      w0 === "ROLLBACK" ||
      w0 === "ABORT" ||
      (w0 === "START" && w1 === "TRANSACTION") ||
      (w0 === "PREPARE" && w1 === "TRANSACTION")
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
      const canon = canonicalizeTargetForComparison(createdPart);
      createdPartitioned.add(canon);
      const dot = canon.indexOf(".");
      if (dot !== -1) {
        createdPartitioned.add(canon.slice(dot + 1));
      }
    }

    const depTarget = extractCatalogDependentTargetFromStatement(stmt);
    if (depTarget !== undefined) {
      catalogDependentTargets.push({
        target: depTarget.target,
        isQualified: depTarget.isQualified,
        statementIndex: i,
      });
      const canonTarget = canonicalizeTargetForComparison(depTarget.target);
      const bareTarget = canonTarget.includes(".")
        ? canonTarget.slice(canonTarget.indexOf(".") + 1)
        : canonTarget;
      if (createdPartitioned.has(canonTarget) || createdPartitioned.has(bareTarget)) {
        hasSameScriptPartitionedUtility = true;
      }
    }
  }

  return {
    statements,
    hasExplicitTxControl,
    hasTransactionScopedOrAdvisorySql,
    hasUnconditionalNonTx,
    setsSearchPath,
    catalogDependentTargets,
    hasSameScriptPartitionedUtility,
  };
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
  const segments = lexSqlSegments(sql);
  for (const seg of segments) {
    if (seg.kind === "comment" && NON_TX_DIRECTIVE_RE.test(seg.text)) {
      return true;
    }
  }
  for (const stmt of splitTopLevelSqlStatements(sql)) {
    if (statementRequiresNonTransactionalExecution(stmt)) {
      return true;
    }
  }
  return false;
}
