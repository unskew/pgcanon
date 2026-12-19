/**
 * Core invariant: Rosetta Baseline 3 (`raw-pg`) wrapping the clean hand-written
 * Iteration 0 PostgreSQL 18 SQL oracles plus a minimal hand-written catalog
 * check representing typical raw-SQL meta-test discipline.
 */

import {
  type AntiTodoPort,
  createRawPgOracle,
  type RawPgOracleDrivers,
} from "@pgcanon/example-anti-todo";
import type { PgDriver } from "@pgcanon/kernel";

export function createRawPgBaseline(drivers: RawPgOracleDrivers): AntiTodoPort {
  return createRawPgOracle(drivers);
}

/**
 * Tier 2 catalog-drift check representative of a disciplined raw-PG project:
 * verifies RLS enabled/forced on public tables and checks primary expected
 * constraint names, without full privilege/ACL/search_path/policy deparsing.
 */
export async function verifyRawPgCatalog(driver: PgDriver): Promise<{
  readonly ok: boolean;
  readonly findings: readonly string[];
}> {
  const findings: string[] = [];

  const rls = await driver.query<{
    readonly relname: string;
    readonly relrowsecurity: string | boolean;
    readonly relforcerowsecurity: string | boolean;
  }>(
    `SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
       FROM pg_catalog.pg_class c
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname = 'public' AND c.relkind = 'r' AND c.relname <> 'currencies'`,
  );
  const isTrue = (v: string | boolean) => v === true || v === "t" || v === "true";
  for (const row of rls.rows) {
    if (!isTrue(row.relrowsecurity) || !isTrue(row.relforcerowsecurity)) {
      findings.push(`Missing ENABLE/FORCE RLS on public.${row.relname}`);
    }
  }

  const requiredConstraints = [
    "tenants_last_owner",
    "proposals_credited_le_total",
    "proposal_lines_position_unique",
  ];
  const cons = await driver.query<{ readonly conname: string }>(
    `SELECT conname FROM pg_catalog.pg_constraint WHERE conname = ANY($1::text[])`,
    [requiredConstraints],
  );
  const present = new Set(cons.rows.map((r) => r.conname));
  for (const name of requiredConstraints) {
    if (!present.has(name)) {
      findings.push(`Missing required constraint: ${name}`);
    }
  }

  return { ok: findings.length === 0, findings };
}
