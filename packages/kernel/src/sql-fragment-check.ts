/**
 * Core invariant: Pure, zero-dependency structural validation for `expr.sql(codec)`
 * and view/function SQL fragments (failing closed on multi-statement separators,
 * unbalanced delimiters, DML/DDL/transaction keywords, and `pg_catalog.`-qualified
 * SQL grammar productions), plus an optional `libpg_query`-compatible AST verifier.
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

const GRAMMAR_PRODUCTIONS = new Set(["greatest", "least", "coalesce", "nullif", "current_user"]);

/**
 * Strips SQL string literals, dollar-quoted strings, quoted identifiers, and
 * comments while checking delimiter balance, returning unquoted SQL tokens for
 * structural keyword and grammar validation.
 */
function scanSqlFragment(fragment: string): string {
  let out = "";
  let i = 0;
  let parenDepth = 0;

  while (i < fragment.length) {
    const ch = fragment[i];
    const next = fragment[i + 1];

    // Line comment `-- ... \n`
    if (ch === "-" && next === "-") {
      i += 2;
      while (i < fragment.length && fragment[i] !== "\n") i += 1;
      out += " ";
      continue;
    }

    // Nested block comment `/* ... */` (PostgreSQL supports nested /* /* */ */)
    if (ch === "/" && next === "*") {
      let depth = 1;
      i += 2;
      while (i < fragment.length && depth > 0) {
        if (fragment[i] === "/" && fragment[i + 1] === "*") {
          depth += 1;
          i += 2;
        } else if (fragment[i] === "*" && fragment[i + 1] === "/") {
          depth -= 1;
          i += 2;
        } else {
          i += 1;
        }
      }
      if (depth !== 0) {
        throw new PgCanonInvariantError(
          "PGCANON_SQL_FRAGMENT_UNBALANCED",
          "Unclosed block comment /* ... */ in SQL fragment",
        );
      }
      out += " ";
      continue;
    }

    // Single-quoted string literal `'...'` (with `''` escapes)
    if (ch === "'") {
      i += 1;
      let closed = false;
      while (i < fragment.length) {
        if (fragment[i] === "'") {
          if (fragment[i + 1] === "'") {
            i += 2;
            continue;
          }
          i += 1;
          closed = true;
          break;
        }
        i += 1;
      }
      if (!closed) {
        throw new PgCanonInvariantError(
          "PGCANON_SQL_FRAGMENT_UNBALANCED",
          "Unclosed single-quoted literal in SQL fragment",
        );
      }
      out += " '' ";
      continue;
    }

    // Double-quoted identifier `"..."` (with `""` escapes)
    if (ch === '"') {
      i += 1;
      let closed = false;
      while (i < fragment.length) {
        if (fragment[i] === '"') {
          if (fragment[i + 1] === '"') {
            i += 2;
            continue;
          }
          i += 1;
          closed = true;
          break;
        }
        i += 1;
      }
      if (!closed) {
        throw new PgCanonInvariantError(
          "PGCANON_SQL_FRAGMENT_UNBALANCED",
          "Unclosed double-quoted identifier in SQL fragment",
        );
      }
      out += ' "" ';
      continue;
    }

    // Dollar-quoted string `$tag$...$tag$` (distinguished from positional `$1`)
    if (ch === "$") {
      const rest = fragment.slice(i);
      const tagMatch = /^\$([A-Za-z_][A-Za-z0-9_]*)?\$/.exec(rest);
      if (tagMatch !== null) {
        const tag = tagMatch[0];
        const endIdx = fragment.indexOf(tag, i + tag.length);
        if (endIdx === -1) {
          throw new PgCanonInvariantError(
            "PGCANON_SQL_FRAGMENT_UNBALANCED",
            `Unclosed dollar-quoted string ${tag} in SQL fragment`,
          );
        }
        i = endIdx + tag.length;
        out += " '' ";
        continue;
      }
    }

    if (ch === ";") {
      throw new PgCanonInvariantError(
        "PGCANON_SQL_FRAGMENT_MULTI_STMT",
        "Statement terminator ';' is forbidden inside an expression SQL fragment",
      );
    }

    if (ch === "(") {
      parenDepth += 1;
    } else if (ch === ")") {
      parenDepth -= 1;
      if (parenDepth < 0) {
        throw new PgCanonInvariantError(
          "PGCANON_SQL_FRAGMENT_UNBALANCED",
          "Unexpected closing parenthesis ')' in SQL fragment",
        );
      }
    }

    out += ch;
    i += 1;
  }

  if (parenDepth !== 0) {
    throw new PgCanonInvariantError(
      "PGCANON_SQL_FRAGMENT_UNBALANCED",
      `Unbalanced parentheses in SQL fragment (depth ${parenDepth})`,
    );
  }
  return out;
}

/**
 * Validates that a SQL expression fragment is structurally safe and adheres to
 * PostgreSQL 18 grammar rules. Throws `PgCanonInvariantError` on any violation.
 */
export function assertSafeSqlFragment(fragment: string): void {
  const trimmed = fragment.trim();
  if (trimmed === "") {
    throw new PgCanonInvariantError(
      "PGCANON_SQL_FRAGMENT_EMPTY",
      "SQL expression fragment must not be empty",
    );
  }

  const stripped = scanSqlFragment(trimmed);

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

  // Ban DML/DDL/transaction keywords outside quotes/comments.
  for (const match of stripped.matchAll(/\b([a-z_][a-z0-9_]*)\b/gi)) {
    const word = (match[1] ?? "").toUpperCase();
    if (DISALLOWED_KEYWORDS.has(word)) {
      throw new PgCanonInvariantError(
        "PGCANON_SQL_FRAGMENT_DISALLOWED_KEYWORD",
        `Keyword "${word}" is disallowed inside an expression SQL fragment`,
      );
    }
  }
}

/**
 * Minimal port matching `libpg_query` (`parse` or `parseSync`) so consumers can
 * optionally attach real PostgreSQL C-parser AST validation without bloating
 * `@pgcanon/kernel`'s runtime dependencies.
 */
export interface PgQueryParserPort {
  parse(
    sql: string,
  ):
    | Promise<{ readonly stmts?: readonly { readonly stmt?: Readonly<Record<string, unknown>> }[] }>
    | { readonly stmts?: readonly { readonly stmt?: Readonly<Record<string, unknown>> }[] };
}

/**
 * Runs both the built-in zero-dependency check and an optional `libpg_query`
 * structural AST check by parsing `SELECT (${fragment})` and asserting a single
 * pure expression `SelectStmt` (zero `withClause`, zero `fromClause`, 1 target).
 */
export async function validateSqlFragmentWithParser(
  fragment: string,
  parser?: PgQueryParserPort,
): Promise<void> {
  assertSafeSqlFragment(fragment);
  if (parser === undefined) return;

  let parsed: {
    readonly stmts?: readonly { readonly stmt?: Readonly<Record<string, unknown>> }[];
  };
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
