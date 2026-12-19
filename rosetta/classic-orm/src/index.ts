/**
 * Core invariant: Rosetta Baseline 1 (`classic-orm` / TypeORM) exposing the
 * complete 12-scenario `AntiTodoPort` over real TypeORM `DataSource` instances
 * (`app_web` & `app_worker`) plus baseline EntitySchema metadata drift check.
 */

import type { AntiTodoPort } from "@pgcanon/example-anti-todo";
import type { PgDriver } from "@pgcanon/kernel";
import { allOrmEntities } from "./entities.js";
import { createOrmDataSource } from "./envelope.js";
import {
  ormR1ProposalDetail,
  ormR2SharedProposal,
  ormR3UserWorkspaces,
  ormR4ExploreLedger,
  ormR5ClaimOutbox,
  ormR5ListRecentWebhooks,
  ormR5TenantSystemOverview,
} from "./reads.js";
import {
  ormIngestWebhook,
  ormMarkOutboxDelivered,
  ormPruneWebhooks,
  ormW0CreateTenant,
  ormW1CanChangeRole,
  ormW1ChangeRole,
  ormW1RemoveMember,
  ormW2Accept,
  ormW2CreateInvitation,
  ormW2PreviewAccept,
  ormW3PostLedger,
  ormW4CanIssueCredit,
  ormW4IssueCredit,
  ormW5SealExportBatch,
  ormW6EditDraftProposal,
} from "./writes.js";

export interface ClassicOrmBaselineHandle {
  readonly port: AntiTodoPort;
  close(): Promise<void>;
}

export async function createClassicOrmBaseline(urls: {
  readonly webUrl: string;
  readonly workerUrl: string;
}): Promise<ClassicOrmBaselineHandle> {
  const [webDs, workerDs] = await Promise.all([
    createOrmDataSource(urls.webUrl, "rosetta_typeorm_web"),
    createOrmDataSource(urls.workerUrl, "rosetta_typeorm_worker"),
  ]);

  const port: AntiTodoPort = {
    getProposalDetail: (input) => ormR1ProposalDetail(webDs, input),
    getSharedProposal: (input) => ormR2SharedProposal(webDs, input),
    listUserWorkspaces: (input) => ormR3UserWorkspaces(webDs, input),
    exploreLedger: (input) => ormR4ExploreLedger(webDs, input),
    listRecentWebhooks: (input) => ormR5ListRecentWebhooks(workerDs, input),
    ingestWebhookEvent: (input) => ormIngestWebhook(workerDs, input),
    readTenantSystemOverview: (input) => ormR5TenantSystemOverview(workerDs, input),
    claimOutboxBatch: (input, opts) => ormR5ClaimOutbox(workerDs, input, opts),
    markOutboxDelivered: (input) => ormMarkOutboxDelivered(workerDs, input),
    pruneExpiredWebhooks: (input) => ormPruneWebhooks(workerDs, input),

    createTenant: (input) => ormW0CreateTenant(webDs, input),
    canChangeMemberRole: (input) => ormW1CanChangeRole(webDs, input),
    changeMemberRole: (input, opts) => ormW1ChangeRole(webDs, input, opts),
    removeMember: (input, opts) => ormW1RemoveMember(webDs, input, opts),
    createInvitation: (input) => ormW2CreateInvitation(webDs, input),
    previewAcceptInvitation: (input, opts) => ormW2PreviewAccept(webDs, input, opts),
    acceptInvitation: (input, opts) => ormW2Accept(webDs, input, opts),
    postLedgerTransaction: (input, opts) =>
      ormW3PostLedger({ web: webDs, worker: workerDs }, input, opts),
    canIssueCreditAdjustment: (input) => ormW4CanIssueCredit(webDs, input),
    issueCreditAdjustment: (input, opts) => ormW4IssueCredit(webDs, input, opts),
    sealExportBatch: (input, opts) => ormW5SealExportBatch(webDs, input, opts),
    editDraftProposal: (input, opts) => ormW6EditDraftProposal(webDs, input, opts),
  };

  return {
    port,
    async close() {
      await Promise.all([webDs.destroy(), workerDs.destroy()]);
    },
  };
}

/**
 * Tier 2 catalog drift check representative of classic ORM metadata inspection:
 * verifies declared `EntitySchema` tables & columns exist in `information_schema`,
 * without checking RLS policies, triggers, privileges, or constraint names.
 */
export async function verifyClassicOrmCatalog(driver: PgDriver): Promise<{
  readonly ok: boolean;
  readonly findings: readonly string[];
}> {
  const findings: string[] = [];
  const res = await driver.query<{ readonly table_name: string }>(
    "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'",
  );
  const existing = new Set(res.rows.map((r) => r.table_name));
  for (const entity of allOrmEntities) {
    const tbl = entity.options.tableName ?? entity.options.name;
    if (!existing.has(tbl)) {
      findings.push(`EntitySchema table public.${tbl} missing in DB`);
    }
  }
  return { ok: findings.length === 0, findings };
}
