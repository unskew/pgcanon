/**
 * Core invariant: The assertion the audit regressions share for an operation that must
 * fail closed with a specific `PgCanonInvariantError` code.
 */

import { isPgCanonInvariantError } from "@pgcanon/core";
import { expect } from "vitest";

/** Awaits `fn` and requires a `PgCanonInvariantError` whose code is `code`. */
export async function expectInvariant(fn: () => unknown, code: string): Promise<void> {
  try {
    await fn();
    expect.unreachable(`Expected PgCanonInvariantError(${code})`);
  } catch (err) {
    expect(isPgCanonInvariantError(err) && err.code === code, `Got: ${String(err)}`).toBe(true);
  }
}
