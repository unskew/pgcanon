/**
 * Core invariant: Binds all 12 Iteration 0a/0b raw-PG 18 SQL oracles (`R1–R5`,
 * `W0–W6`) to distinct `app_web` and `app_worker` drivers (never sharing a
 * privileged role).
 */

import type { PgDriver } from "@pgcanon/kernel";
import type { AntiTodoPort } from "../port.js";
import { runR1GetProposalDetail } from "./r1-proposal-detail.js";
import { runR2GetSharedProposal } from "./r2-shared-proposal.js";
import { runR3ListUserWorkspaces } from "./r3-workspaces.js";
import { runR4ExploreLedger } from "./r4-ledger-explorer.js";
import {
  runR5ClaimOutboxBatch,
  runR5IngestWebhookEvent,
  runR5ListRecentWebhooks,
  runR5MarkOutboxDelivered,
  runR5PruneExpiredWebhooks,
  runR5ReadTenantSystemOverview,
} from "./r5-system-worker.js";
import { runW0CreateTenant } from "./w0-create-tenant.js";
import {
  runW1CanChangeMemberRole,
  runW1ChangeMemberRole,
  runW1RemoveMember,
} from "./w1-member-role.js";
import {
  runW2AcceptInvitation,
  runW2CreateInvitation,
  runW2PreviewAcceptInvitation,
} from "./w2-invitations.js";
import { runW3PostLedgerTransaction } from "./w3-post-ledger.js";
import {
  runW4CanIssueCreditAdjustment,
  runW4IssueCreditAdjustment,
} from "./w4-credit-adjustment.js";
import { runW5SealExportBatch } from "./w5-seal-export-batch.js";
import { runW6EditDraftProposal } from "./w6-edit-proposal.js";

export interface RawPgOracleDrivers {
  readonly web: PgDriver;
  readonly worker: PgDriver;
}

export function createRawPgOracle(drivers: RawPgOracleDrivers): AntiTodoPort {
  return {
    // R1–R5
    getProposalDetail: (input) => runR1GetProposalDetail(drivers.web, input),
    getSharedProposal: (input) => runR2GetSharedProposal(drivers.web, input),
    listUserWorkspaces: (input) => runR3ListUserWorkspaces(drivers.web, input),
    exploreLedger: (input) => runR4ExploreLedger(drivers.web, input),

    listRecentWebhooks: (input) => runR5ListRecentWebhooks(drivers.worker, input),
    ingestWebhookEvent: (input) => runR5IngestWebhookEvent(drivers.worker, input),
    readTenantSystemOverview: (input) => runR5ReadTenantSystemOverview(drivers.worker, input),
    claimOutboxBatch: (input, opts) => runR5ClaimOutboxBatch(drivers.worker, input, opts),
    markOutboxDelivered: (input) => runR5MarkOutboxDelivered(drivers.worker, input),
    pruneExpiredWebhooks: (input) => runR5PruneExpiredWebhooks(drivers.worker, input),

    // W0–W6
    createTenant: (input) => runW0CreateTenant(drivers.web, input),

    canChangeMemberRole: (input) => runW1CanChangeMemberRole(drivers.web, input),
    changeMemberRole: (input, opts) => runW1ChangeMemberRole(drivers.web, input, opts),
    removeMember: (input, opts) => runW1RemoveMember(drivers.web, input, opts),

    createInvitation: (input) => runW2CreateInvitation(drivers.web, input),
    previewAcceptInvitation: (input, opts) =>
      runW2PreviewAcceptInvitation(drivers.web, input, opts),
    acceptInvitation: (input, opts) => runW2AcceptInvitation(drivers.web, input, opts),

    postLedgerTransaction: (input, opts) => runW3PostLedgerTransaction(drivers, input, opts),

    canIssueCreditAdjustment: (input) => runW4CanIssueCreditAdjustment(drivers.web, input),
    issueCreditAdjustment: (input, opts) => runW4IssueCreditAdjustment(drivers.web, input, opts),

    sealExportBatch: (input, opts) => runW5SealExportBatch(drivers.web, input, opts),

    editDraftProposal: (input, opts) => runW6EditDraftProposal(drivers.web, input, opts),
  };
}

/** Backwards-compatible alias for Iteration 0a callers. */
export const createRawPgOracle0a = createRawPgOracle;
