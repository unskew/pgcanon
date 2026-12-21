/**
 * Compact SemanticOverlay and Graph-free queue descriptor for the billing starter.
 * Declares only facts PostgreSQL cannot infer from SQL DDL alone — with zero
 * runtime dependency on `@pgcanon/verify`.
 */

import { codecs, defineOverlay, nullableField, queueFromOverlay } from "@pgcanon/tx";

export const billingOverlay = defineOverlay({
  defaultSchema: "public",
  tables: {
    tenants: {
      scope: { kind: "tenant", tenantKey: "id" },
      primaryKey: ["id"],
      lifecycle: { kind: "mutable" },
    },
    tenant_members: {
      scope: { kind: "tenant" },
      primaryKey: ["tenant_id", "user_id"],
      lifecycle: { kind: "mutable" },
    },
    wallets: {
      scope: { kind: "tenant" },
      primaryKey: ["tenant_id", "id"],
      lifecycle: { kind: "mutable" },
    },
    wallet_events: {
      scope: { kind: "tenant" },
      primaryKey: ["tenant_id", "id"],
      lifecycle: { kind: "appendOnly" },
    },
    webhook_outbox: {
      scope: { kind: "sink", tenantKey: "tenant_id" },
      primaryKey: ["tenant_id", "id"],
      lifecycle: {
        kind: "queue",
        leaseEpochColumn: "lease_epoch",
        retentionDays: 30,
        ageColumn: "updated_at",
        mutableDeliveryColumns: [
          "status",
          "attempts",
          "lease_epoch",
          "available_at",
          "delivered_at",
          "updated_at",
        ],
        pruneFunction: "app.prune_webhook_outbox",
      },
    },
  },
  invariants: [
    {
      kind: "counterOnAnchor",
      name: "tenants_owner_count",
      anchorTable: "tenants",
      counterColumn: "owner_count",
      sourceTable: "tenant_members",
      ownerRole: "invariant_owner",
      triggerName: "tenant_members_sync_owner_count",
      constraintName: "tenants_owner_count_positive",
      readPredicateSql: "owner_count >= 1",
      recomputeSql:
        "SELECT count(*)::integer FROM public.tenant_members tm WHERE tm.tenant_id = t.id AND tm.role = 'owner'",
    },
  ],
  lockOrder: [
    ["tenants", "wallets"],
    ["wallets", "wallet_events"],
  ],
  receipts: {
    table: "public.command_receipts",
    uniqueConstraint: "command_receipts_idempotency_unique",
  },
});

export const webhookOutboxQueue = queueFromOverlay(billingOverlay, "webhook_outbox", {
  columns: {
    tenant_id: codecs.uuid,
    id: codecs.uuid,
    topic: codecs.text,
    payload_json: codecs.jsonb,
    status: codecs.text,
    attempts: codecs.integer,
    lease_epoch: nullableField(codecs.uuid),
    available_at: codecs.timestamptz,
    delivered_at: nullableField(codecs.timestamptz),
    updated_at: codecs.timestamptz,
  },
});
