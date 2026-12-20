/**
 * Core invariant: Pure, zero-dependency SQL identifier, operation-label, and
 * PostgreSQL type-name validators shared across `@pgcanon/tx`, `@pgcanon/verify`,
 * and `@pgcanon/kernel/projection` without pulling in expression formatting or
 * regex SQL fragment checks.
 */

import { PgCanonInvariantError } from "./errors.js";

export const UTF8 = new TextEncoder();
export const SAFE_IDENT_RE = /^[a-z_][a-z0-9_]*$/i;
const SAFE_QUALIFIED_FN_RE = /^[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*$/i;
export const MAX_PG_IDENT_BYTES = 63;

export function assertSqlIdentifier(ident: string, label: string): string {
  if (!SAFE_IDENT_RE.test(ident)) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_IDENTIFIER",
      `Invalid SQL identifier for ${label}: ${JSON.stringify(ident)}`,
    );
  }
  const bytes = UTF8.encode(ident).length;
  if (bytes > MAX_PG_IDENT_BYTES) {
    throw new PgCanonInvariantError(
      "PGCANON_ALIAS_TOO_LONG",
      `SQL identifier "${ident}" for ${label} is ${bytes} UTF-8 bytes (PostgreSQL limit is 63 bytes)`,
    );
  }
  return ident;
}

export function assertQualifiedFunctionName(fnName: string): string {
  if (!SAFE_QUALIFIED_FN_RE.test(fnName)) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_FUNCTION_NAME",
      `Function name must be schema-qualified identifier: ${JSON.stringify(fnName)}`,
    );
  }
  for (const part of fnName.split(".")) assertSqlIdentifier(part, "functionName");
  return fnName;
}

const SAFE_OP_LABEL_RE = /^[A-Za-z0-9_.:-]+$/;

/**
 * Validates an operation label embedded in `/* pgcanon:op=... *\/` attribution
 * comments so caller-supplied names can never close the comment or smuggle SQL.
 */
export function assertOperationLabel(label: string): string {
  if (!SAFE_OP_LABEL_RE.test(label) || label.length > 200) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_OPERATION_NAME",
      `Operation name must match ${SAFE_OP_LABEL_RE.source} (max 200 chars): ${JSON.stringify(label)}`,
    );
  }
  return label;
}

/** Formats a validated `/* pgcanon:op=<label> *\/` attribution comment. */
export function opComment(label: string): string {
  return `/* pgcanon:op=${assertOperationLabel(label)} */`;
}

const SAFE_PG_TYPE_RE =
  /^[a-z_][a-z0-9_]*(\.[a-z_][a-z0-9_]*)?(\s*\(\s*\d+(\s*,\s*\d+)?\s*\))?(\[\])*$/i;
const MULTI_WORD_PG_TYPE_RE =
  /^(double precision|(character varying|bit varying)(\s*\(\s*\d+\s*\))?|(timestamp|time)(\s*\(\s*\d+\s*\))?\s+with(out)? time zone)(\[\])*$/i;

/** Validates a PostgreSQL type name used in `$n::<type>` casts (e.g. `uuid`, `numeric(12,2)`, `text[]`). */
export function assertPgTypeName(pgType: string, label: string): string {
  if (SAFE_PG_TYPE_RE.test(pgType)) {
    const baseName = pgType.split(/[([\s]/, 1)[0] ?? "";
    for (const part of baseName.split(".")) {
      assertSqlIdentifier(part, label);
    }
    return pgType;
  }
  if (MULTI_WORD_PG_TYPE_RE.test(pgType)) {
    return pgType;
  }
  throw new PgCanonInvariantError(
    "PGCANON_INVALID_PG_TYPE",
    `Invalid PostgreSQL type name for ${label}: ${JSON.stringify(pgType)}`,
  );
}
