/**
 * Core invariant: Pure, zero-I/O shared contract constants and resolvers used
 * identically by `@pgcanon/tx`, `@pgcanon/verify`, and `@pgcanon/kernel`
 * (canonical `app` schema, bootstrap secret tables, and command receipt store
 * defaults).
 */

import { PgCanonInvariantError } from "./errors.js";
import type { ReceiptStoreSpec } from "./shared-types.js";

export const CANONICAL_APP_SCHEMA = "app";

export const BOOTSTRAP_SECRET_TABLES: ReadonlySet<string> = new Set([
  `${CANONICAL_APP_SCHEMA}._scope_secret`,
  `${CANONICAL_APP_SCHEMA}._system_audit_secret`,
]);

export const DEFAULT_RECEIPT_TABLE = "public.command_receipts";
export const DEFAULT_RECEIPT_UNIQUE_CONSTRAINT = "command_receipts_idempotency_unique";

const QUALIFIED_TABLE_RE = /^[a-z_][a-z0-9_]{0,62}\.[a-z_][a-z0-9_]{0,62}$/;
const PLAIN_IDENT_RE = /^[a-z_][a-z0-9_]{0,62}$/;

export interface ResolvedReceiptStore {
  readonly table: string;
  readonly uniqueConstraint: string;
}

/**
 * Pure shared resolver for `ReceiptStoreSpec` ensuring execution (`withScope`,
 * `createTxRunner`) and verification (`verifyOverlay`) enforce identical
 * default table names, constraint names, and identifier rules.
 */
export function resolveReceiptStoreSpec(
  declared: ReceiptStoreSpec | undefined,
): ResolvedReceiptStore {
  if (declared === undefined) {
    return {
      table: DEFAULT_RECEIPT_TABLE,
      uniqueConstraint: DEFAULT_RECEIPT_UNIQUE_CONSTRAINT,
    };
  }
  const table = declared.table ?? DEFAULT_RECEIPT_TABLE;
  const uniqueConstraint = declared.uniqueConstraint ?? DEFAULT_RECEIPT_UNIQUE_CONSTRAINT;
  if (typeof table !== "string" || !QUALIFIED_TABLE_RE.test(table)) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_RECEIPT_STORE",
      `Receipt table must be a schema-qualified lower-case identifier, got ${JSON.stringify(table)}`,
    );
  }
  if (typeof uniqueConstraint !== "string" || !PLAIN_IDENT_RE.test(uniqueConstraint)) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_RECEIPT_STORE",
      `Receipt uniqueConstraint must be a lower-case identifier, got ${JSON.stringify(uniqueConstraint)}`,
    );
  }
  return { table, uniqueConstraint };
}
