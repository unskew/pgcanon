/**
 * Core invariant: Rosetta Baseline 4 (`pgcanon`) implementing the complete
 * 12-scenario `AntiTodoPort` strictly through `@pgcanon/kernel` primitives
 * (`Graph`, `Projection`, `Transition`, `claimQueueBatch`, `verifySchema`).
 */

import {
  type AntiTodoPort,
  antiTodoGraph,
  type ClaimedOutboxMessage,
  type CreditAvailability,
  createInvitationTransition,
  type MemberMutationAvailability,
  type MemberMutationGuard,
  runR1Projection,
  runR2Projection,
  runR3Projection,
  runR4Projection,
  runR5TenantOverviewProjection,
  runR5WebhooksProjection,
  runW0Transition,
  runW1CanChangeRole,
  runW1ChangeRoleTransition,
  runW1RemoveMemberTransition,
  runW2AcceptTransition,
  runW2PreviewTransition,
  runW3Transition,
  runW4CanIssueCredit,
  runW4Transition,
  runW5Transition,
  runW6Transition,
  type WebhookEventView,
} from "@pgcanon/example-anti-todo";
import {
  apply,
  asSystem,
  assertCanonicalPgInstant,
  asTenant,
  claimQueueBatch,
  codecs,
  completeQueueItem,
  definerTransition,
  outputShape,
  type PgDriver,
  type PgInstant,
  sqlTransition,
  verifySchema,
} from "@pgcanon/kernel";

const ingestWebhookTransition = sqlTransition<
  {
    readonly provider: string;
    readonly eventId: string;
    readonly payload: Record<string, unknown>;
  },
  {
    readonly id: typeof codecs.uuid;
    readonly provider: typeof codecs.text;
    readonly eventId: typeof codecs.text;
    readonly payload: typeof codecs.jsonb;
    readonly receivedAt: typeof codecs.timestamptz;
  },
  never,
  "DuplicateWebhookEvent",
  readonly ["worker"]
>(antiTodoGraph, {
  name: "r5.ingest_webhook_event",
  scopes: ["worker"],
  touchesTables: ["webhook_events"],
  output: outputShape({
    id: codecs.uuid,
    provider: codecs.text,
    eventId: codecs.text,
    payload: codecs.jsonb,
    receivedAt: codecs.timestamptz,
  }),
  onConstraint: {
    webhook_events_provider_event_unique: "DuplicateWebhookEvent",
  },
  execute: async ({ input, runEffect }) => {
    if (input.provider.trim() === "" || input.eventId.trim() === "") {
      return {
        kind: "rejected",
        reason: {
          kind: "InvalidInput",
          issues: [{ path: ["provider"], message: "provider and eventId must be non-empty" }],
        },
      };
    }
    const rows = await runEffect({
      kind: "insert",
      table: "webhook_events",
      values: {
        provider: input.provider,
        event_id: input.eventId,
        payload_json: input.payload,
      },
      returning: ["id", "provider", "event_id", "payload_json", "received_at"],
    });
    const row = rows[0];
    if (row === undefined) return { kind: "rejected", reason: { kind: "NotFound" } };
    return {
      kind: "applied",
      value: {
        id: row["id"] ?? "",
        provider: row["provider"] ?? "",
        eventId: row["event_id"] ?? "",
        payload: JSON.parse(row["payload_json"] ?? "null") as unknown,
        receivedAt: assertCanonicalPgInstant(row["received_at"] ?? "", "receivedAt"),
      } satisfies WebhookEventView,
    };
  },
});

const pruneWebhooksTransition = definerTransition<
  { readonly batchLimit: number },
  { readonly deletedCount: typeof codecs.integer },
  never,
  never,
  readonly ["worker"]
>(antiTodoGraph, {
  name: "r5.prune_expired_webhooks",
  scopes: ["worker"],
  touchesTables: ["webhook_events"],
  output: outputShape({ deletedCount: codecs.integer }),
  functionName: "app.prune_webhook_events",
  argTypes: ["integer"],
  args: ({ input }) => [input.batchLimit],
  selectColumns: [{ sqlExpr: "app.prune_webhook_events::text", alias: "deletedCount" }],
});

export interface RosettaPgCanonDrivers {
  readonly web: PgDriver;
  readonly worker: PgDriver;
}

export function createPgCanonBaseline(drivers: RosettaPgCanonDrivers): AntiTodoPort {
  return {
    // R1–R5
    getProposalDetail: (input) => runR1Projection(drivers.web, input),
    getSharedProposal: (input) => runR2Projection(drivers.web, input),
    listUserWorkspaces: (input) => runR3Projection(drivers.web, input),
    exploreLedger: (input) => runR4Projection(drivers.web, input),

    listRecentWebhooks: (input) => runR5WebhooksProjection(drivers.worker, input),
    ingestWebhookEvent: async (input) =>
      await apply(drivers.worker, ingestWebhookTransition, asSystem(input.actor), {
        provider: input.provider,
        eventId: input.eventId,
        payload: input.payload,
      }),
    readTenantSystemOverview: (input) => runR5TenantOverviewProjection(drivers.worker, input),
    claimOutboxBatch: async (input) => {
      const res = await claimQueueBatch(drivers.worker, antiTodoGraph, {
        table: "outbox_messages",
        scope: asSystem(input.actor),
        limit: input.limit,
        leaseSeconds: input.leaseSeconds,
        selectColumns: [
          "tenant_id",
          "id",
          "topic",
          "payload_json",
          "status",
          "attempts",
          "available_at",
          "created_at",
        ],
      });
      return {
        status: "ok",
        value: res.items.map(
          (row): ClaimedOutboxMessage => ({
            tenantId: String(row["tenant_id"] ?? ""),
            id: String(row["id"] ?? ""),
            topic: String(row["topic"] ?? ""),
            payload: row["payload_json"],
            status: row["status"] as ClaimedOutboxMessage["status"],
            attempts: Number(row["attempts"] ?? 0),
            availableAt: row["available_at"] as PgInstant,
            createdAt: row["created_at"] as PgInstant,
          }),
        ),
        metrics: res.metrics,
      };
    },
    markOutboxDelivered: async (input) => {
      const res = await completeQueueItem(drivers.worker, antiTodoGraph, {
        table: "outbox_messages",
        scope: asSystem(input.actor),
        key: { tenant_id: input.tenantId, id: input.messageId },
        status: "delivered",
      });
      if (!res.updated) {
        return { status: "rejected", reason: { kind: "NotFound" }, metrics: res.metrics };
      }
      return {
        status: "applied",
        value: { deliveredAt: new Date().toISOString().replace("Z", "000Z") as PgInstant },
        metrics: res.metrics,
      };
    },
    pruneExpiredWebhooks: async (input) => {
      const res = await apply(drivers.worker, pruneWebhooksTransition, asSystem("retention"), {
        batchLimit: input.batchLimit ?? 1_000,
      });
      if (res.status === "applied" || res.status === "replayed") {
        return { status: "ok", value: res.value, metrics: res.metrics };
      }
      return {
        status: "failed",
        reason: { kind: "Forbidden" },
        metrics: res.metrics,
      };
    },

    // W0–W6
    createTenant: (input) => runW0Transition(drivers.web, input),
    canChangeMemberRole: async (input) => {
      const res = await runW1CanChangeRole(drivers.web, input);
      if (res.status === "failed") return res;
      if (res.value.allowed) {
        return { status: "ok", value: { allowed: true }, metrics: res.metrics };
      }
      const r = res.value.reason;
      const mapped: MemberMutationAvailability["reason"] =
        r.kind === "GuardFailed" ? (r.guard as MemberMutationGuard) : r.kind;
      return {
        status: "ok",
        value: { allowed: false, reason: mapped },
        metrics: res.metrics,
      };
    },
    changeMemberRole: (input, opts) =>
      runW1ChangeRoleTransition(drivers.web, input, {
        maxRetries: 0,
        ...(opts?.testHooks !== undefined ? { testHooks: opts.testHooks } : {}),
      }),
    removeMember: (input, opts) =>
      runW1RemoveMemberTransition(drivers.web, input, {
        maxRetries: 0,
        ...(opts?.testHooks !== undefined ? { testHooks: opts.testHooks } : {}),
      }),
    createInvitation: async (input) =>
      await apply(
        drivers.web,
        createInvitationTransition,
        asTenant(input.tenantId, input.actorUserId),
        {
          email: input.email,
          role: input.role,
          token: input.token,
          expiresAt: input.expiresAt,
        },
      ),
    previewAcceptInvitation: async (input, opts) => {
      const res = await runW2PreviewTransition(drivers.web, input, {
        ...(opts?.testHooks !== undefined ? { testHooks: opts.testHooks } : {}),
      });
      // Adapt kernel `status: "previewed"` to AntiTodoPort's pre-Wave-B `TransitionResult` contract.
      if (res.status === "previewed") {
        return { status: "applied", value: res.value, metrics: res.metrics };
      }
      return res;
    },
    acceptInvitation: (input, opts) =>
      runW2AcceptTransition(drivers.web, input, {
        maxRetries: 0,
        ...(opts?.testHooks !== undefined ? { testHooks: opts.testHooks } : {}),
      }),
    postLedgerTransaction: (input, opts) =>
      runW3Transition(drivers, input, {
        maxRetries: 0,
        ...(opts?.testHooks !== undefined ? { testHooks: opts.testHooks } : {}),
      }),
    canIssueCreditAdjustment: async (input) => {
      const res = await runW4CanIssueCredit(drivers.web, input);
      if (res.status === "failed") return res;
      const remaining = (res.value.detail?.["remainingCreditMinor"] as bigint | undefined) ?? 0n;
      if (res.value.allowed) {
        return {
          status: "ok",
          value: { allowed: true, remainingCreditMinor: remaining },
          metrics: res.metrics,
        };
      }
      const r = res.value.reason;
      const reason: CreditAvailability["reason"] =
        r.kind === "NotFound" || r.kind === "Forbidden"
          ? r.kind
          : r.guard === "proposalNotCreditable"
            ? "proposalNotCreditable"
            : "noRemainingCredit";
      return {
        status: "ok",
        value: { allowed: false, remainingCreditMinor: remaining, reason },
        metrics: res.metrics,
      };
    },
    issueCreditAdjustment: (input, opts) =>
      runW4Transition(drivers.web, input, {
        maxRetries: 0,
        ...(opts?.testHooks !== undefined ? { testHooks: opts.testHooks } : {}),
      }),
    sealExportBatch: (input, opts) =>
      runW5Transition(drivers.web, input, {
        maxRetries: 0,
        ...(opts?.testHooks !== undefined ? { testHooks: opts.testHooks } : {}),
      }),
    editDraftProposal: (input, opts) =>
      runW6Transition(drivers.web, input, {
        maxRetries: 0,
        ...(opts?.testHooks !== undefined ? { testHooks: opts.testHooks } : {}),
      }),
  };
}

/** Tier 2 catalog drift verifier: full PG 18 exact-mode `verifySchema`. */
export async function verifyPgCanonCatalog(driver: PgDriver): Promise<{
  readonly ok: boolean;
  readonly findings: readonly string[];
}> {
  const report = await verifySchema(driver, antiTodoGraph, { mode: "exact" });
  return {
    ok: report.ok,
    findings: report.diagnostics.map((d) => `[${d.category}] ${d.object}: ${d.message}`),
  };
}
