/**
 * Core invariant: Binds the Iteration 0a raw-PG 18 SQL oracles to distinct
 * `app_web` and `app_worker` drivers (never sharing a privileged role).
 */

import type { PgDriver } from "@pgcanon/kernel";
import type { AntiTodoPort0a } from "../port.js";
import { runR3ListUserWorkspaces } from "./r3-workspaces.js";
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

export interface RawPgOracleDrivers {
  readonly web: PgDriver;
  readonly worker: PgDriver;
}

export function createRawPgOracle0a(drivers: RawPgOracleDrivers): AntiTodoPort0a {
  return {
    listUserWorkspaces: (input) => runR3ListUserWorkspaces(drivers.web, input),

    listRecentWebhooks: (input) => runR5ListRecentWebhooks(drivers.worker, input),
    ingestWebhookEvent: (input) => runR5IngestWebhookEvent(drivers.worker, input),
    readTenantSystemOverview: (input) => runR5ReadTenantSystemOverview(drivers.worker, input),
    claimOutboxBatch: (input, opts) => runR5ClaimOutboxBatch(drivers.worker, input, opts),
    markOutboxDelivered: (input) => runR5MarkOutboxDelivered(drivers.worker, input),
    pruneExpiredWebhooks: (input) => runR5PruneExpiredWebhooks(drivers.worker, input),

    createTenant: (input) => runW0CreateTenant(drivers.web, input),

    canChangeMemberRole: (input) => runW1CanChangeMemberRole(drivers.web, input),
    changeMemberRole: (input, opts) => runW1ChangeMemberRole(drivers.web, input, opts),
    removeMember: (input, opts) => runW1RemoveMember(drivers.web, input, opts),

    createInvitation: (input) => runW2CreateInvitation(drivers.web, input),
    previewAcceptInvitation: (input, opts) =>
      runW2PreviewAcceptInvitation(drivers.web, input, opts),
    acceptInvitation: (input, opts) => runW2AcceptInvitation(drivers.web, input, opts),
  };
}
