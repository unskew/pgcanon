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

function unbalanced(message: string): PgCanonInvariantError {
  return new PgCanonInvariantError("PGCANON_SQL_FRAGMENT_UNBALANCED", message);
}

function isIdentChar(ch: string | undefined): boolean {
  return ch !== undefined && /[A-Za-z0-9_$]/.test(ch);
}

/**
 * Splits SQL text into code, comment, single-quoted / `E''` string,
 * dollar-quoted, and double-quoted identifier segments. Throws
 * `PGCANON_SQL_FRAGMENT_UNBALANCED` on any unterminated delimiter.
 */
export function lexSqlSegments(sql: string): readonly SqlSegment[] {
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
      while (i < sql.length && sql[i] !== "\n") i += 1;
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
      // `E'...'` escape strings honor backslash escapes; standard strings only `''`.
      const prev = code[code.length - 1];
      const prevPrev = code[code.length - 2];
      const escapeString = (prev === "E" || prev === "e") && !isIdentChar(prevPrev);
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

    // Dollar-quoted string `$tag$...$tag$` (distinguished from positional `$1`
    // and from identifiers containing `$`).
    if (ch === "$" && !isIdentChar(code[code.length - 1])) {
      const tagMatch = /^\$([A-Za-z_][A-Za-z0-9_]*)?\$/.exec(sql.slice(i));
      if (tagMatch !== null) {
        const tag = tagMatch[0];
        const endIdx = sql.indexOf(tag, i + tag.length);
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

const SQL_CODE_TOKEN_RE = /[A-Za-z_][A-Za-z0-9_$]*|;/g;
const STATEMENT_HEAD_TOKEN_RE = /[A-Za-z_][A-Za-z0-9_$]*|[()]/g;
const NON_TX_DIRECTIVE_RE = /--\s*pgcanon:\s*non-transactional\b/i;
const REINDEX_TARGETS = new Set(["INDEX", "TABLE", "SCHEMA", "DATABASE", "SYSTEM"]);

/**
 * Splits a SQL script into individual top-level statements using
 * `lexSqlSegments`, preserving dollar-quoted blocks (`DO $$ ... $$`),
 * single-quoted strings, comments (including Drizzle Kit `--> statement-breakpoint`),
 * and SQL-standard `BEGIN ATOMIC ... END` routine bodies (including nested
 * `CASE ... END` expressions inside `BEGIN ATOMIC`). Empty or comment-only
 * segments are omitted.
 */
export function splitTopLevelSqlStatements(sql: string): readonly string[] {
  const segments = lexSqlSegments(sql);
  const statements: string[] = [];
  let buf = "";
  let hasCode = false;
  let atomicDepth = 0;
  let caseDepth = 0;
  let pendingBegin = false;

  const flushStmt = (): void => {
    const trimmed = buf.trim();
    if (hasCode && trimmed.length > 0) {
      statements.push(trimmed);
    }
    buf = "";
    hasCode = false;
    pendingBegin = false;
  };

  for (const seg of segments) {
    if (seg.kind !== "code") {
      buf += seg.text;
      if (seg.kind !== "comment") {
        hasCode = true;
        pendingBegin = false;
      }
      continue;
    }

    const text = seg.text;
    let lastIdx = 0;
    for (const match of text.matchAll(SQL_CODE_TOKEN_RE)) {
      const idx = match.index ?? 0;
      const tok = match[0];
      const between = text.slice(lastIdx, idx);
      if (between.trim().length > 0) {
        hasCode = true;
        pendingBegin = false;
      }
      buf += between;

      if (tok === ";") {
        pendingBegin = false;
        if (atomicDepth === 0) {
          flushStmt();
        } else {
          buf += ";";
          hasCode = true;
        }
      } else {
        const upper = tok.toUpperCase();
        if (upper === "BEGIN") {
          pendingBegin = true;
        } else if (upper === "ATOMIC" && pendingBegin) {
          atomicDepth += 1;
          pendingBegin = false;
        } else {
          pendingBegin = false;
          if (atomicDepth > 0) {
            if (upper === "CASE") {
              caseDepth += 1;
            } else if (upper === "END") {
              if (caseDepth > 0) {
                caseDepth -= 1;
              } else {
                atomicDepth -= 1;
              }
            }
          }
        }
        buf += tok;
        hasCode = true;
      }
      lastIdx = idx + tok.length;
    }

    const tail = text.slice(lastIdx);
    if (tail.trim().length > 0) {
      hasCode = true;
      pendingBegin = false;
    }
    buf += tail;
  }

  flushStmt();
  return statements;
}

function statementRequiresNonTransactionalExecution(stmt: string): boolean {
  const tokens: string[] = [];
  for (const seg of lexSqlSegments(stmt)) {
    if (seg.kind !== "code") continue;
    for (const match of seg.text.matchAll(STATEMENT_HEAD_TOKEN_RE)) {
      tokens.push(match[0].toUpperCase());
      if (tokens.length >= 24) break;
    }
    if (tokens.length >= 24) break;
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
    const detachIdx = tokens.indexOf("DETACH", 2);
    if (
      detachIdx !== -1 &&
      tokens[detachIdx + 1] === "PARTITION" &&
      tokens.indexOf("CONCURRENTLY", detachIdx + 2) !== -1
    ) {
      return true;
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
        else if (tokens[idx] === "CONCURRENTLY") return true;
        idx += 1;
      }
    }
    if (REINDEX_TARGETS.has(tokens[idx] ?? "") && tokens[idx + 1] === "CONCURRENTLY") {
      return true;
    }
  }
  return false;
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
