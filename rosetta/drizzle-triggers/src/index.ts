/**
 * Core invariant: Rosetta Baseline 2 (`drizzle-triggers`) exposing the complete
 * 12-scenario `AntiTodoPort` over real `drizzle-orm/node-postgres` pools plus
 * hand-written catalog meta-tests checking RLS, triggers, constraints, and
 * `SECURITY DEFINER` search_path.
 */

import type { AntiTodoPort } from "@pgcanon/example-anti-todo";
import type { PgDriver } from "@pgcanon/kernel";
import { createDrizzlePool } from "./envelope.js";
import {
  drizzleR1ProposalDetail,
  drizzleR2SharedProposal,
  drizzleR3UserWorkspaces,
  drizzleR4ExploreLedger,
  drizzleR5ClaimOutbox,
  drizzleR5ListRecentWebhooks,
  drizzleR5TenantSystemOverview,
} from "./reads.js";
import {
  drizzleIngestWebhook,
  drizzleMarkOutboxDelivered,
  drizzlePruneWebhooks,
  drizzleW0CreateTenant,
  drizzleW1CanChangeRole,
  drizzleW1ChangeRole,
  drizzleW1RemoveMember,
  drizzleW2Accept,
  drizzleW2CreateInvitation,
  drizzleW2PreviewAccept,
  drizzleW3PostLedger,
  drizzleW4CanIssueCredit,
  drizzleW4IssueCredit,
  drizzleW5SealExportBatch,
  drizzleW6EditDraftProposal,
} from "./writes.js";

export interface DrizzleBaselineHandle {
  readonly port: AntiTodoPort;
  close(): Promise<void>;
}

export function createDrizzleBaseline(urls: {
  readonly webUrl: string;
  readonly workerUrl: string;
}): DrizzleBaselineHandle {
  const webPool = createDrizzlePool(urls.webUrl, "rosetta_drizzle_web");
  const workerPool = createDrizzlePool(urls.workerUrl, "rosetta_drizzle_worker");

  const port: AntiTodoPort = {
    getProposalDetail: (input) => drizzleR1ProposalDetail(webPool, input),
    getSharedProposal: (input) => drizzleR2SharedProposal(webPool, input),
    listUserWorkspaces: (input) => drizzleR3UserWorkspaces(webPool, input),
    exploreLedger: (input) => drizzleR4ExploreLedger(webPool, input),
    listRecentWebhooks: (input) => drizzleR5ListRecentWebhooks(workerPool, input),
    ingestWebhookEvent: (input) => drizzleIngestWebhook(workerPool, input),
    readTenantSystemOverview: (input) => drizzleR5TenantSystemOverview(workerPool, input),
    claimOutboxBatch: (input, opts) => drizzleR5ClaimOutbox(workerPool, input, opts),
    markOutboxDelivered: (input) => drizzleMarkOutboxDelivered(workerPool, input),
    pruneExpiredWebhooks: (input) => drizzlePruneWebhooks(workerPool, input),

    createTenant: (input) => drizzleW0CreateTenant(webPool, input),
    canChangeMemberRole: (input) => drizzleW1CanChangeRole(webPool, input),
    changeMemberRole: (input, opts) => drizzleW1ChangeRole(webPool, input, opts),
    removeMember: (input, opts) => drizzleW1RemoveMember(webPool, input, opts),
    createInvitation: (input) => drizzleW2CreateInvitation(webPool, input),
    previewAcceptInvitation: (input, opts) => drizzleW2PreviewAccept(webPool, input, opts),
    acceptInvitation: (input, opts) => drizzleW2Accept(webPool, input, opts),
    postLedgerTransaction: (input, opts) =>
      drizzleW3PostLedger({ web: webPool, worker: workerPool }, input, opts),
    canIssueCreditAdjustment: (input) => drizzleW4CanIssueCredit(webPool, input),
    issueCreditAdjustment: (input, opts) => drizzleW4IssueCredit(webPool, input, opts),
    sealExportBatch: (input, opts) => drizzleW5SealExportBatch(webPool, input, opts),
    editDraftProposal: (input, opts) => drizzleW6EditDraftProposal(webPool, input, opts),
  };

  return {
    port,
    async close() {
      await Promise.all([webPool.end(), workerPool.end()]);
    },
  };
}

/**
 * Tier 2 catalog meta-test representative of a well-engineered Drizzle +
 * hand-written PL/pgSQL trigger codebase: checks RLS, triggers enabled,
 * key constraints, and `SECURITY DEFINER` pinned search_path, while omitting
 * deep ACL / column-grant / policy-matrix deparsing.
 */
export async function verifyDrizzleCatalog(driver: PgDriver): Promise<{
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
  for (const r of rls.rows) {
    if (!isTrue(r.relrowsecurity) || !isTrue(r.relforcerowsecurity)) {
      findings.push(`RLS not enabled+forced on public.${r.relname}`);
    }
  }

  const disabledTrg = await driver.query<{ readonly tgname: string; readonly relname: string }>(
    `SELECT t.tgname, c.relname
       FROM pg_catalog.pg_trigger t
       JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname = 'public' AND NOT t.tgisinternal AND t.tgenabled NOT IN ('O','A')`,
  );
  for (const r of disabledTrg.rows) {
    findings.push(`Disabled trigger ${r.tgname} on ${r.relname}`);
  }

  const badDefiner = await driver.query<{ readonly proname: string }>(
    `SELECT p.proname
       FROM pg_catalog.pg_proc p
       JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
      WHERE n.nspname = 'app' AND p.prosecdef
        AND NOT EXISTS (
          SELECT 1 FROM unnest(coalesce(p.proconfig, ARRAY[]::text[])) cfg
           WHERE cfg LIKE 'search_path=%pg_temp%'
        )`,
  );
  for (const r of badDefiner.rows) {
    findings.push(`SECURITY DEFINER function app.${r.proname} missing pinned pg_temp search_path`);
  }

  const expectedConstraints = [
    "tenants_last_owner",
    "proposals_credited_le_total",
    "proposal_lines_position_unique",
    "export_batches_tenant_code_unique",
  ];
  const cons = await driver.query<{ readonly conname: string }>(
    "SELECT conname FROM pg_catalog.pg_constraint WHERE conname = ANY($1::text[])",
    [expectedConstraints],
  );
  const found = new Set(cons.rows.map((r) => r.conname));
  for (const name of expectedConstraints) {
    if (!found.has(name)) findings.push(`Missing expected constraint ${name}`);
  }

  return { ok: findings.length === 0, findings };
}
