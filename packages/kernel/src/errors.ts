/**
 * Core invariant: Sentinel errors carry `Symbol.for("pgcanon/...")` brands so
 * cross-bundle checks stay reliable, while `assertNever` enforces exhaustive
 * tagged-union handling across the codebase.
 */

const INVARIANT_ERROR_BRAND = Symbol.for("pgcanon/invariant-error");

export interface PgDatabaseError extends Error {
  readonly code?: string;
  readonly severity?: string;
  readonly detail?: string;
  readonly hint?: string;
  readonly schema?: string;
  readonly table?: string;
  readonly column?: string;
  readonly constraint?: string;
}

export class PgCanonInvariantError extends Error {
  readonly [INVARIANT_ERROR_BRAND] = true;
  readonly code: string;
  readonly remediation?: string;

  constructor(code: string, message: string, options?: { cause?: unknown; remediation?: string }) {
    super(message, options?.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = "PgCanonInvariantError";
    this.code = code;
    if (options?.remediation !== undefined) {
      this.remediation = options.remediation;
    }
  }
}

export function isPgCanonInvariantError(value: unknown): value is PgCanonInvariantError {
  return (
    typeof value === "object" &&
    value !== null &&
    INVARIANT_ERROR_BRAND in value &&
    (value as Record<symbol, unknown>)[INVARIANT_ERROR_BRAND] === true
  );
}

export function isPgDatabaseError(value: unknown): value is PgDatabaseError {
  if (!(value instanceof Error)) {
    return false;
  }
  const maybe = value as { code?: unknown };
  return typeof maybe.code === "string" && maybe.code.length === 5;
}

export function assertNever(value: never, context = "Unexpected union variant"): never {
  throw new PgCanonInvariantError("PGCANON_ASSERT_NEVER", `${context}: ${JSON.stringify(value)}`);
}
