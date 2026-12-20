/**
 * Core invariant: Pure SHA-256 hashing helpers using `node:crypto` only.
 * Zero `catalog-*`, `pg`, or filesystem imports.
 */

import { createHash } from "node:crypto";

/** Computes lowercase hex SHA-256 of UTF-8 text. */
export function sha256Hex(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

/** Computes lowercase hex SHA-256 over a whitespace-normalized SQL function body (`prosrc`). */
export function functionBodySha256(source: string): string {
  const normalized = source.trim().replaceAll(/\s+/g, " ");
  return sha256Hex(normalized);
}
