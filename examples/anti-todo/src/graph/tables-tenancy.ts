/**
 * Core invariant: Module A + system/outbox table definitions for the Anti-Todo
 * domain (8 Iteration 0a tables), declaring exact scopes, lifecycles, grant
 * matrices, constraints, indexes, and triggers matching `0002_tenancy_and_system.sql`.
 */

import { col, defineTable } from "@pgcanon/kernel";

export const tenancyAndSystemTables = {
  currencies: defineTable("currencies", {
    scope: { kind: "global", public: true },
    lifecycle: { kind: "mutable" },
    columns: {
      code: col.text(),
      minor_units: col.smallint(),
    },
    primaryKey: ["code"],
    grants: {
      app_web: { select: true },
      app_worker: { select: true },
    },
    checks: [{ name: "currencies_code_iso4217" }, { name: "currencies_minor_units_range" }],
  }),

  users: defineTable("users", {
    scope: { kind: "principal", userKey: "id", coMemberHelper: "app.is_user_in_current_tenant" },
    lifecycle: { kind: "mutable" },
    columns: {
      id: col.uuid().default(),
      email: col.text().sensitive(),
      name: col.text(),
      created_at: col.timestamptz().default(),
    },
    primaryKey: ["id"],
    grants: {
      app_web: { select: true },
      app_worker: { select: true },
      invariant_owner: { select: true },
    },
    uniques: [{ name: "users_email_unique", columns: ["email"] }],
    checks: [{ name: "users_email_normalized" }, { name: "users_name_nonempty" }],
  }),

  tenants: defineTable("tenants", {
    scope: { kind: "tenant", tenantKey: "id", memberUserBridge: true, tokenPolicy: "invite" },
    lifecycle: { kind: "mutable" },
    columns: {
      id: col.uuid().default(),
      name: col.text(),
      created_by: col.uuid(),
      owner_count: col.integer().default(),
      created_at: col.timestamptz().default(),
    },
    primaryKey: ["id"],
    grants: {
      app_web: { select: true, update: ["name"] },
      app_worker: { select: true },
      invariant_owner: { select: true, insert: true, update: ["owner_count"] },
      audit_writer: { select: true },
      purge_owner: { select: true, delete: true },
    },
    foreignKeys: [
      {
        name: "tenants_created_by_fk",
        columns: ["created_by"],
        referencesTable: "users",
        referencesColumns: ["id"],
        onDelete: "RESTRICT",
      },
    ],
    checks: [{ name: "tenants_name_nonempty" }, { name: "tenants_owner_count_nonneg" }],
    triggers: [
      {
        name: "tenants_last_owner",
        updateOf: ["owner_count"],
        functionName: "app.check_tenants_last_owner",
        timing: "AFTER",
        events: ["INSERT", "UPDATE"],
        deferrable: "IMMEDIATE",
        raisedConstraints: ["tenants_last_owner"],
      },
    ],
  }),

  tenant_members: defineTable("tenant_members", {
    scope: { kind: "tenant", memberUserBridge: true, tokenPolicy: "invite" },
    lifecycle: { kind: "mutable" },
    columns: {
      tenant_id: col.uuid(),
      user_id: col.uuid(),
      role: col.enum("owner", "member", "viewer"),
      created_at: col.timestamptz().default(),
    },
    primaryKey: ["tenant_id", "user_id"],
    grants: {
      app_web: { select: true, insert: true, update: ["role"], delete: true },
      app_worker: { select: true },
      invariant_owner: { select: true, insert: true },
      purge_owner: { select: true, delete: true },
    },
    foreignKeys: [
      {
        name: "tenant_members_tenant_fk",
        columns: ["tenant_id"],
        referencesTable: "tenants",
        referencesColumns: ["id"],
        onDelete: "RESTRICT",
      },
      {
        name: "tenant_members_user_fk",
        columns: ["user_id"],
        referencesTable: "users",
        referencesColumns: ["id"],
        onDelete: "RESTRICT",
      },
    ],
    checks: [{ name: "tenant_members_role_check" }],
    indexes: [{ name: "idx_tenant_members_user_tenant", columns: ["user_id", "tenant_id"] }],
    triggers: [
      {
        name: "tenant_members_sync_owner_count",
        updateOf: ["role"],
        functionName: "app.sync_tenant_owner_count",
        timing: "AFTER",
        events: ["INSERT", "UPDATE", "DELETE"],
        raisedConstraints: ["tenant_members_immutable_tenant"],
      },
    ],
  }),

  tenant_invitations: defineTable("tenant_invitations", {
    scope: { kind: "tenant", memberUserBridge: true, tokenPolicy: "invite" },
    lifecycle: { kind: "mutable" },
    columns: {
      tenant_id: col.uuid(),
      id: col.uuid().default(),
      token_hash: col.text().sensitive(),
      email: col.text().sensitive(),
      role: col.enum("owner", "member", "viewer"),
      status: col.enum("pending", "accepted", "revoked").default(),
      expires_at: col.timestamptz(),
      accepted_at: col.timestamptz().nullable(),
      revoked_at: col.timestamptz().nullable(),
      created_by: col.uuid(),
      created_at: col.timestamptz().default(),
    },
    primaryKey: ["tenant_id", "id"],
    grants: {
      app_web: { select: true, insert: true, update: ["status", "accepted_at", "revoked_at"] },
      app_worker: { select: true },
      invariant_owner: { select: true },
      purge_owner: { select: true, delete: true },
    },
    foreignKeys: [
      {
        name: "tenant_invitations_tenant_fk",
        columns: ["tenant_id"],
        referencesTable: "tenants",
        referencesColumns: ["id"],
        onDelete: "RESTRICT",
      },
      {
        name: "tenant_invitations_created_by_fk",
        columns: ["created_by"],
        referencesTable: "users",
        referencesColumns: ["id"],
        onDelete: "RESTRICT",
      },
    ],
    uniques: [
      { name: "tenant_invitations_tenant_token_unique", columns: ["tenant_id", "token_hash"] },
    ],
    checks: [
      { name: "tenant_invitations_token_hash_hex" },
      { name: "tenant_invitations_email_normalized" },
      { name: "tenant_invitations_role_check" },
      { name: "tenant_invitations_status_check" },
      { name: "tenant_invitations_status_timestamps" },
    ],
    indexes: [
      { name: "idx_tenant_invitations_token_hash", columns: ["token_hash"] },
      {
        name: "idx_tenant_invitations_email_pending",
        columns: ["email", "expires_at"],
        where: "status = 'pending'",
      },
    ],
    triggers: [
      {
        name: "tenant_invitations_state_machine",
        functionName: "app.enforce_invitation_state_machine",
        timing: "BEFORE",
        events: ["INSERT", "UPDATE"],
        raisedConstraints: [
          "tenant_invitations_state_machine",
          "tenant_invitations_immutable_fields",
        ],
      },
    ],
  }),

  system_access_log: defineTable("system_access_log", {
    scope: { kind: "tenant" },
    lifecycle: {
      kind: "appendOnlyWithRetention",
      minAgeDays: 365,
      actor: "job:audit-retention",
      ageColumn: "entered_at",
      pruneFunction: "app.prune_system_access_log",
    },
    columns: {
      tenant_id: col.uuid(),
      id: col.uuid().default(),
      xid: col.xid8(),
      actor: col.text(),
      reason: col.text(),
      entered_at: col.timestamptz().default(),
    },
    primaryKey: ["tenant_id", "id"],
    grants: {
      app_worker: { select: true },
      audit_writer: { select: true, insert: true },
      retention_owner: { select: true, delete: true },
      purge_owner: { select: true, delete: true },
    },
    foreignKeys: [
      {
        name: "system_access_log_tenant_fk",
        columns: ["tenant_id"],
        referencesTable: "tenants",
        referencesColumns: ["id"],
        onDelete: "RESTRICT",
      },
    ],
    checks: [
      { name: "system_access_log_actor_nonempty" },
      { name: "system_access_log_reason_nonempty" },
    ],
    indexes: [
      { name: "idx_system_access_log_tenant_xid", columns: ["tenant_id", "xid"] },
      { name: "idx_system_access_log_entered_at", columns: ["entered_at", "id"] },
    ],
    triggers: [
      {
        name: "system_access_log_stamp_entered_at",
        functionName: "app.stamp_system_access_log_entered_at",
        timing: "BEFORE",
        events: ["INSERT"],
      },
      {
        name: "system_access_log_forbid_update",
        functionName: "app.forbid_mutation",
        timing: "BEFORE",
        events: ["UPDATE"],
        raisedConstraints: ["system_access_log_append_only"],
      },
      {
        name: "system_access_log_forbid_truncate",
        functionName: "app.forbid_mutation",
        timing: "BEFORE",
        events: ["TRUNCATE"],
        raisedConstraints: ["system_access_log_append_only"],
      },
      {
        name: "system_access_log_retention_delete",
        functionName: "app.guard_system_access_log_retention_delete",
        timing: "BEFORE",
        events: ["DELETE"],
        raisedConstraints: ["system_access_log_retention_guard"],
      },
    ],
  }),

  outbox_messages: defineTable("outbox_messages", {
    scope: { kind: "sink" },
    lifecycle: {
      kind: "queue",
      claimable: true,
      retentionDays: 30,
      ageColumn: "created_at",
      mutableDeliveryColumns: ["status", "attempts", "available_at", "delivered_at"],
      pruneFunction: "app.prune_outbox_messages",
    },
    columns: {
      tenant_id: col.uuid(),
      id: col.uuid().default(),
      topic: col.text(),
      payload_json: col.jsonb(),
      status: col.enum("pending", "processing", "delivered", "failed").default(),
      attempts: col.integer().default(),
      available_at: col.timestamptz().default(),
      delivered_at: col.timestamptz().nullable(),
      created_at: col.timestamptz().default(),
    },
    primaryKey: ["tenant_id", "id"],
    grants: {
      app_web: { insert: ["tenant_id", "id", "topic", "payload_json", "available_at"] },
      app_worker: {
        select: true,
        insert: ["tenant_id", "id", "topic", "payload_json", "available_at"],
        update: ["status", "attempts", "available_at", "delivered_at"],
      },
      retention_owner: { select: true, delete: true },
      purge_owner: { select: true, delete: true },
    },
    foreignKeys: [
      {
        name: "outbox_messages_tenant_fk",
        columns: ["tenant_id"],
        referencesTable: "tenants",
        referencesColumns: ["id"],
        onDelete: "RESTRICT",
      },
    ],
    checks: [
      { name: "outbox_messages_topic_nonempty" },
      { name: "outbox_messages_status_check" },
      { name: "outbox_messages_attempts_nonneg" },
    ],
    indexes: [
      {
        name: "idx_outbox_messages_claimable",
        columns: ["available_at", "id"],
        where: "status IN ('pending', 'processing') AND delivered_at IS NULL",
      },
      {
        name: "idx_outbox_messages_retention",
        columns: ["created_at", "id"],
        where: "status IN ('delivered', 'failed')",
      },
    ],
    triggers: [
      {
        name: "outbox_messages_stamp_created_at",
        functionName: "app.stamp_outbox_created_at",
        timing: "BEFORE",
        events: ["INSERT"],
      },
      {
        name: "outbox_messages_immutable_payload",
        functionName: "app.guard_outbox_payload_immutable",
        timing: "BEFORE",
        events: ["UPDATE"],
        raisedConstraints: ["outbox_messages_immutable_payload"],
      },
      {
        name: "outbox_messages_forbid_truncate",
        functionName: "app.forbid_mutation",
        timing: "BEFORE",
        events: ["TRUNCATE"],
        raisedConstraints: ["outbox_messages_append_only"],
      },
      {
        name: "outbox_messages_retention_delete",
        functionName: "app.guard_outbox_retention_delete",
        timing: "BEFORE",
        events: ["DELETE"],
        raisedConstraints: ["outbox_messages_retention_guard"],
      },
    ],
  }),

  webhook_events: defineTable("webhook_events", {
    scope: { kind: "system" },
    lifecycle: {
      kind: "appendOnlyWithRetention",
      minAgeDays: 90,
      actor: "job:webhook-retention",
      ageColumn: "received_at",
      pruneFunction: "app.prune_webhook_events",
    },
    columns: {
      id: col.uuid().default(),
      provider: col.text(),
      event_id: col.text(),
      payload_json: col.jsonb(),
      received_at: col.timestamptz().default(),
    },
    primaryKey: ["id"],
    grants: {
      app_worker: { select: true, insert: true },
      retention_owner: { select: true, delete: true },
    },
    uniques: [{ name: "webhook_events_provider_event_unique", columns: ["provider", "event_id"] }],
    checks: [
      { name: "webhook_events_provider_nonempty" },
      { name: "webhook_events_event_id_nonempty" },
    ],
    indexes: [{ name: "idx_webhook_events_received_at", columns: ["received_at", "id"] }],
    triggers: [
      {
        name: "webhook_events_stamp_received_at",
        functionName: "app.stamp_webhook_received_at",
        timing: "BEFORE",
        events: ["INSERT"],
      },
      {
        name: "webhook_events_forbid_update",
        functionName: "app.forbid_mutation",
        timing: "BEFORE",
        events: ["UPDATE"],
        raisedConstraints: ["webhook_events_append_only"],
      },
      {
        name: "webhook_events_forbid_truncate",
        functionName: "app.forbid_mutation",
        timing: "BEFORE",
        events: ["TRUNCATE"],
        raisedConstraints: ["webhook_events_append_only"],
      },
      {
        name: "webhook_events_retention_delete",
        functionName: "app.guard_webhook_retention_delete",
        timing: "BEFORE",
        events: ["DELETE"],
        raisedConstraints: ["webhook_events_retention_guard"],
      },
    ],
  }),
} as const;
