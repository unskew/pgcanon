/**
 * Core invariant: Pure, zero-dependency SQL lexer + structural validation for
 * `expr.sql(codec)` and view/function SQL fragments (failing closed on
 * multi-statement separators, unbalanced delimiters, DML/DDL/transaction
 * keywords, session-mutating / side-channel functions such as `set_config` and
 * `pg_sleep`, unbound raw `$n` placeholders, `visibleTo`-gated column names, and
 * `pg_catalog.`-qualified SQL grammar productions), plus an optional
 * `libpg_query`-compatible AST verifier. The lexer is shared with the CTE write
 * compiler so placeholder renumbering and table-footprint extraction never look
 * inside string literals, dollar-quoted bodies, or comments.
 */

import { PgCanonInvariantError } from "./errors.js";

const DISALLOWED_KEYWORDS = new Set([
  "INSERT",
  "UPDATE",
  "DELETE",
  "MERGE",
  "DROP",
  "ALTER",
  "CREATE",
  "TRUNCATE",
  "GRANT",
  "REVOKE",
  "BEGIN",
  "COMMIT",
  "ROLLBACK",
  "SAVEPOINT",
  "SET",
  "RESET",
  "COPY",
  "EXECUTE",
  "PREPARE",
  "DEALLOCATE",
  "DO",
  "VACUUM",
  "ANALYZE",
  "CLUSTER",
  "LOCK",
  "LISTEN",
  "NOTIFY",
]);

/**
 * Functions that mutate session/transaction state, forge scope GUCs, stall the
 * backend, touch the server filesystem, or signal other backends. None of them
 * is ever legitimate inside a read-side expression fragment.
 */
const DISALLOWED_FUNCTIONS = new Set([
  "set_config",
  "pg_sleep",
  "pg_sleep_for",
  "pg_sleep_until",
  "pg_terminate_backend",
  "pg_cancel_backend",
  "pg_reload_conf",
  "pg_read_file",
  "pg_read_binary_file",
  "pg_ls_dir",
  "pg_stat_file",
  "lo_import",
  "lo_export",
  "dblink",
  "dblink_exec",
  "pg_advisory_lock",
  "pg_advisory_xact_lock",
  "pg_notify",
]);

const GRAMMAR_PRODUCTIONS = new Set(["greatest", "least", "coalesce", "nullif", "current_user"]);
const SAFE_IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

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

/**
 * Returns SQL with comments blanked, string / dollar literals replaced by `''`,
 * and double-quoted identifiers unquoted (when they are plain identifiers) so
 * keyword, function, table, and placeholder scans see only executable tokens.
 */
export function stripSqlLiterals(sql: string): string {
  let out = "";
  for (const seg of lexSqlSegments(sql)) {
    switch (seg.kind) {
      case "code":
        out += seg.text;
        break;
      case "comment":
        out += " ";
        break;
      case "string":
      case "dollar":
        out += " '' ";
        break;
      case "quotedIdent": {
        const inner = seg.text.slice(1, -1).replaceAll('""', '"');
        out += SAFE_IDENT_RE.test(inner) ? ` ${inner.toLowerCase()} ` : ' "" ';
        break;
      }
    }
  }
  return out;
}

/** Rewrites only the executable (code) segments of `sql`, copying literals and comments verbatim. */
export function mapSqlCodeSegments(sql: string, fn: (code: string) => string): string {
  return lexSqlSegments(sql)
    .map((seg) => (seg.kind === "code" ? fn(seg.text) : seg.text))
    .join("");
}

function previousNonSpace(text: string, idx: number): string | undefined {
  for (let j = idx - 1; j >= 0; j -= 1) {
    const c = text[j];
    if (c !== undefined && !/\s/.test(c)) return c;
  }
  return undefined;
}

function nextNonSpace(text: string, idx: number): string | undefined {
  for (let j = idx; j < text.length; j += 1) {
    const c = text[j];
    if (c !== undefined && !/\s/.test(c)) return c;
  }
  return undefined;
}

function assertBalancedSingleStatement(stripped: string): void {
  let depth = 0;
  for (const ch of stripped) {
    if (ch === ";") {
      throw new PgCanonInvariantError(
        "PGCANON_SQL_FRAGMENT_MULTI_STMT",
        "Statement terminator ';' is forbidden inside an expression SQL fragment",
      );
    }
    if (ch === "(") depth += 1;
    if (ch === ")") {
      depth -= 1;
      if (depth < 0) throw unbalanced("Unexpected closing parenthesis ')' in SQL fragment");
    }
  }
  if (depth !== 0) throw unbalanced(`Unbalanced parentheses in SQL fragment (depth ${depth})`);
}

/**
 * Rejects positional `$n` placeholders in author-written (uninterpolated) SQL
 * text, ignoring string literals, dollar-quoted bodies, and comments.
 */
export function assertNoRawPlaceholders(text: string, label = "SQL fragment"): void {
  if (/\$\d/.test(stripSqlLiterals(text))) {
    throw new PgCanonInvariantError(
      "PGCANON_SQL_FRAGMENT_RAW_PLACEHOLDER",
      `Raw positional placeholder ($n) is forbidden in ${label} text; interpolate expr.param(...) instead`,
    );
  }
}

export interface SqlFragmentCheckOptions {
  /**
   * Allow positional `$n` placeholders. Only set when the fragment was
   * assembled by the kernel's own `ParamCollector` (bound parameters); raw
   * author text must never carry unbound placeholders.
   */
  readonly allowPlaceholders?: boolean;
  /** Column names hidden from the current scope by `visibleTo`; any bare or qualified reference fails closed. */
  readonly gatedColumns?: readonly string[];
}

/**
 * Validates that a SQL expression fragment is structurally safe and adheres to
 * PostgreSQL 18 grammar rules. Throws `PgCanonInvariantError` on any violation.
 */
export function assertSafeSqlFragment(fragment: string, options?: SqlFragmentCheckOptions): void {
  const trimmed = fragment.trim();
  if (trimmed === "") {
    throw new PgCanonInvariantError(
      "PGCANON_SQL_FRAGMENT_EMPTY",
      "SQL expression fragment must not be empty",
    );
  }

  const stripped = stripSqlLiterals(trimmed);
  assertBalancedSingleStatement(stripped);

  if (options?.allowPlaceholders !== true) {
    assertNoRawPlaceholders(trimmed);
  }

  // Ban pg_catalog.-qualified SQL parser productions (PG 18 throws 42883!).
  for (const match of stripped.matchAll(/\bpg_catalog\s*\.\s*([a-z_][a-z0-9_]*)\b/gi)) {
    const fnName = (match[1] ?? "").toLowerCase();
    if (GRAMMAR_PRODUCTIONS.has(fnName)) {
      throw new PgCanonInvariantError(
        "PGCANON_SQL_GRAMMAR_QUALIFIED",
        `SQL grammar production "${fnName.toUpperCase()}" must NOT be pg_catalog.-qualified (PostgreSQL throws 42883)`,
      );
    }
  }

  const gated = new Set((options?.gatedColumns ?? []).map((c) => c.toLowerCase()));

  for (const match of stripped.matchAll(/\b([a-z_][a-z0-9_$]*)\b/gi)) {
    const raw = match[1] ?? "";
    const idx = match.index ?? 0;
    const lower = raw.toLowerCase();
    const qualifiedMember = previousNonSpace(stripped, idx) === ".";

    if (gated.has(lower)) {
      throw new PgCanonInvariantError(
        "PGCANON_SQL_FRAGMENT_GATED_COLUMN",
        `SQL fragment references visibleTo-gated column "${raw}" that the current scope may not read`,
      );
    }

    if (DISALLOWED_FUNCTIONS.has(lower) && nextNonSpace(stripped, idx + raw.length) === "(") {
      throw new PgCanonInvariantError(
        "PGCANON_SQL_FRAGMENT_DISALLOWED_FUNCTION",
        `Function "${lower}" is disallowed inside an expression SQL fragment`,
      );
    }

    // `a.do` / `t.set` are column references after a qualifier dot, never statements.
    if (!qualifiedMember && DISALLOWED_KEYWORDS.has(raw.toUpperCase())) {
      throw new PgCanonInvariantError(
        "PGCANON_SQL_FRAGMENT_DISALLOWED_KEYWORD",
        `Keyword "${raw.toUpperCase()}" is disallowed inside an expression SQL fragment`,
      );
    }
  }
}

export interface PgQueryParseResult {
  readonly stmts?: readonly { readonly stmt?: Readonly<Record<string, unknown>> }[];
}

/**
 * Minimal port matching `libpg_query` (`parse` or `parseSync`) so consumers can
 * optionally attach real PostgreSQL C-parser AST validation without bloating
 * `@pgcanon/kernel`'s runtime dependencies.
 */
export interface PgQueryParserPort {
  parse(sql: string): Promise<PgQueryParseResult> | PgQueryParseResult;
  /** Optional synchronous parse entry point used by synchronous compilers like `compileCteStatement`. */
  parseSync?(sql: string): PgQueryParseResult;
}

/**
 * Runs both the built-in zero-dependency check and an optional `libpg_query`
 * structural AST check by parsing `SELECT (${fragment})` and asserting a single
 * pure expression `SelectStmt` (zero `withClause`, zero `fromClause`, 1 target).
 */
export async function validateSqlFragmentWithParser(
  fragment: string,
  parser?: PgQueryParserPort,
  options?: SqlFragmentCheckOptions,
): Promise<void> {
  assertSafeSqlFragment(fragment, options);
  if (parser === undefined) return;

  let parsed: PgQueryParseResult;
  try {
    parsed = await parser.parse(`SELECT (${fragment.trim()})`);
  } catch (error) {
    throw new PgCanonInvariantError(
      "PGCANON_SQL_FRAGMENT_PARSE_ERROR",
      `libpg_query rejected SQL fragment: ${error instanceof Error ? error.message : String(error)}`,
      { cause: error },
    );
  }

  const stmts = parsed.stmts ?? [];
  if (stmts.length !== 1) {
    throw new PgCanonInvariantError(
      "PGCANON_SQL_FRAGMENT_MULTI_STMT",
      `Expected exactly 1 parsed statement for SQL fragment, got ${stmts.length}`,
    );
  }
  const selectStmt = stmts[0]?.stmt?.["SelectStmt"] as
    | Readonly<Record<string, unknown>>
    | undefined;
  if (selectStmt === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_SQL_FRAGMENT_NOT_EXPR",
      "libpg_query AST root is not a SelectStmt expression wrapper",
    );
  }
  if (selectStmt["withClause"] !== undefined || selectStmt["fromClause"] !== undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_SQL_FRAGMENT_NOT_EXPR",
      "SQL expression fragment must not introduce WITH or FROM clauses",
    );
  }
  const targetList = selectStmt["targetList"];
  if (!Array.isArray(targetList) || targetList.length !== 1) {
    throw new PgCanonInvariantError(
      "PGCANON_SQL_FRAGMENT_NOT_EXPR",
      "SQL expression fragment must parse to exactly one scalar expression target",
    );
  }
}
