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
const STATEMENT_HEAD_TOKEN_RE = /[A-Za-z_\u0080-\uffff][A-Za-z0-9_$\u0080-\uffff]*|\d+|[(),]/g;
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

function statementRequiresNonTransactionalExecution(stmt: string): boolean {
  const tokens: string[] = [];
  for (const seg of lexSqlSegments(stmt)) {
    if (seg.kind === "string") {
      // Preserve short single-quoted boolean literals (e.g. `REINDEX (CONCURRENTLY 'false')`).
      const inner = seg.text.slice(1, -1).replaceAll("''", "'").trim().toUpperCase();
      if (inner.length > 0 && inner.length <= 8) {
        tokens.push(inner);
      }
      if (tokens.length >= 32) break;
      continue;
    }
    if (seg.kind !== "code") continue;
    for (const match of seg.text.matchAll(STATEMENT_HEAD_TOKEN_RE)) {
      tokens.push(match[0].toUpperCase());
      if (tokens.length >= 32) break;
    }
    if (tokens.length >= 32) break;
  }
  const t0 = tokens[0];
  const t1 = tokens[1];
  const t2 = tokens[2];
  const t3 = tokens[3];
  if (t0 === undefined) return false;
  if (t0 === "VACUUM") return true;
  if (t0 === "ALTER" && t1 === "SYSTEM") return true;
  if (t0 === "DISCARD" && t1 === "ALL") return true;
  if ((t0 === "CREATE" || t0 === "DROP") && (t1 === "DATABASE" || t1 === "TABLESPACE")) {
    return true;
  }
  if (t0 === "CREATE") {
    if (t1 === "INDEX" && t2 === "CONCURRENTLY") return true;
    if (t1 === "UNIQUE" && t2 === "INDEX" && t3 === "CONCURRENTLY") return true;
  }
  if (t0 === "DROP" && t1 === "INDEX" && t2 === "CONCURRENTLY") return true;
  if (t0 === "ALTER" && t1 === "TABLE") {
    // Scan every `DETACH` occurrence so tables literally named `detach`
    // (e.g. `ALTER TABLE detach DETACH PARTITION p1 CONCURRENTLY`) are classified accurately.
    for (let i = 2; i < tokens.length; i += 1) {
      if (
        tokens[i] === "DETACH" &&
        tokens[i + 1] === "PARTITION" &&
        tokens.indexOf("CONCURRENTLY", i + 2) !== -1
      ) {
        return true;
      }
    }
  }
  if (t0 === "REINDEX") {
    let idx = 1;
    if (tokens[idx] === "(") {
      let depth = 1;
      idx += 1;
      while (idx < tokens.length && depth > 0) {
        if (tokens[idx] === "(") depth += 1;
        else if (tokens[idx] === ")") depth -= 1;
        else if (tokens[idx] === "CONCURRENTLY") {
          const optVal = tokens[idx + 1];
          if (optVal !== undefined && PG_FALSE_LITERALS.has(optVal)) {
            idx += 2;
            continue;
          }
          return true;
        }
        idx += 1;
      }
    }
    const target = tokens[idx] ?? "";
    if (target === "SCHEMA" || target === "DATABASE" || target === "SYSTEM") {
      return true;
    }
    if (REINDEX_TARGETS.has(target) && tokens[idx + 1] === "CONCURRENTLY") {
      return true;
    }
  }
  return false;
}

const REINDEX_TARGET_TOKEN_RE = /(?:[\p{L}_][\p{L}\p{N}_$]*|\d+|[().])/gu;

/**
 * Extracts target relation/index identifiers from plain `REINDEX [(...)] TABLE|INDEX <target>`
 * statements inside a SQL script (along with whether any statement in the script declares
 * `PARTITION BY` or alters `search_path`). Used by `executeSqlMigrationStep` to detect
 * partitioned `REINDEX` targets via PostgreSQL's `pg_class.relkind IN ('p', 'I')` while
 * preserving transactional atomicity for ordinary non-partitioned `REINDEX` migrations.
 */
export function extractPlainReindexTargets(sql: string): {
  readonly targets: readonly string[];
  readonly hasPartitionByInScript: boolean;
  readonly hasSearchPathChangeInScript: boolean;
} {
  const targets: string[] = [];
  let hasPartitionByInScript = false;
  let hasSearchPathChangeInScript = false;
  for (const stmt of splitTopLevelSqlStatements(sql)) {
    const rawTokens: string[] = [];
    for (const seg of lexSqlSegments(stmt)) {
      if (seg.kind === "quotedIdent") {
        rawTokens.push(seg.text);
        continue;
      }
      if (seg.kind !== "code") continue;
      for (const m of seg.text.matchAll(REINDEX_TARGET_TOKEN_RE)) {
        rawTokens.push(m[0]);
      }
    }
    for (let i = 0; i < rawTokens.length; i += 1) {
      const upper = rawTokens[i]?.toUpperCase();
      if (upper === "PARTITION" && rawTokens[i + 1]?.toUpperCase() === "BY") {
        hasPartitionByInScript = true;
      } else if (upper === "SEARCH_PATH" || (upper === "SET_CONFIG" && rawTokens[i + 1] === "(")) {
        hasSearchPathChangeInScript = true;
      }
    }
    if (rawTokens[0]?.toUpperCase() !== "REINDEX") continue;
    let idx = 1;
    if (rawTokens[idx] === "(") {
      let depth = 1;
      idx += 1;
      while (idx < rawTokens.length && depth > 0) {
        if (rawTokens[idx] === "(") depth += 1;
        else if (rawTokens[idx] === ")") depth -= 1;
        idx += 1;
      }
    }
    const kind = rawTokens[idx]?.toUpperCase();
    if (kind !== "TABLE" && kind !== "INDEX") continue;
    idx += 1;
    if (rawTokens[idx]?.toUpperCase() === "CONCURRENTLY") {
      idx += 1;
    }
    const firstPart = rawTokens[idx];
    if (firstPart === undefined || firstPart === "(" || firstPart === ")" || firstPart === ".") {
      continue;
    }
    const parts = [firstPart];
    while (
      rawTokens[idx + 1] === "." &&
      rawTokens[idx + 2] !== undefined &&
      rawTokens[idx + 2] !== "(" &&
      rawTokens[idx + 2] !== ")" &&
      rawTokens[idx + 2] !== "."
    ) {
      parts.push(rawTokens[idx + 2] as string);
      idx += 2;
    }
    targets.push(parts.join("."));
  }
  return { targets, hasPartitionByInScript, hasSearchPathChangeInScript };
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
