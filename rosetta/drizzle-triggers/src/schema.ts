/**
 * Core invariant: Complete 17-table Drizzle `pgTable` schema for the Anti-Todo
 * domain (Rosetta Baseline 2: well-engineered Drizzle + PL/pgSQL triggers +
 * catalog meta-tests, sharing the exact same SQL migrations `0001`–`0004`).
 */

import {
  bigint,
  integer,
  jsonb,
  pgTable,
  primaryKey,
  text,
  timestamp,
  uuid,
} from "drizzle-orm/pg-core";

export const users = pgTable("users", {
  id: uuid("id").primaryKey(),
  email: text("email").notNull(),
  name: text("name").notNull(),
  createdAt: timestamp("created_at", { withTimezone: true, mode: "string" }).notNull(),
});

export const tenants = pgTable("tenants", {
  id: uuid("id").primaryKey(),
  name: text("name").notNull(),
  ownerCount: integer("owner_count").notNull(),
  createdAt: timestamp("created_at", { withTimezone: true, mode: "string" }).notNull(),
});

export const tenantMembers = pgTable(
  "tenant_members",
  {
    tenantId: uuid("tenant_id").notNull(),
    userId: uuid("user_id").notNull(),
    role: text("role").notNull(),
    createdAt: timestamp("created_at", { withTimezone: true, mode: "string" }).notNull(),
  },
  (t) => [primaryKey({ columns: [t.tenantId, t.userId] })],
);

export const tenantInvitations = pgTable(
  "tenant_invitations",
  {
    tenantId: uuid("tenant_id").notNull(),
    id: uuid("id").notNull(),
    tokenHash: text("token_hash").notNull(),
    email: text("email").notNull(),
    role: text("role").notNull(),
    status: text("status").notNull(),
    expiresAt: timestamp("expires_at", { withTimezone: true, mode: "string" }).notNull(),
    acceptedAt: timestamp("accepted_at", { withTimezone: true, mode: "string" }),
    createdBy: uuid("created_by").notNull(),
    createdAt: timestamp("created_at", { withTimezone: true, mode: "string" }).notNull(),
  },
  (t) => [primaryKey({ columns: [t.tenantId, t.id] })],
);

export const currencies = pgTable("currencies", {
  code: text("code").primaryKey(),
  minorUnit: integer("minor_unit").notNull(),
  name: text("name").notNull(),
});

export const ledgerAccounts = pgTable(
  "ledger_accounts",
  {
    tenantId: uuid("tenant_id").notNull(),
    id: uuid("id").notNull(),
    code: text("code").notNull(),
    name: text("name").notNull(),
    type: text("type").notNull(),
    currency: text("currency").notNull(),
    archivedAt: timestamp("archived_at", { withTimezone: true, mode: "string" }),
    createdAt: timestamp("created_at", { withTimezone: true, mode: "string" }).notNull(),
  },
  (t) => [primaryKey({ columns: [t.tenantId, t.id] })],
);

export const ledgerTransactions = pgTable(
  "ledger_transactions",
  {
    tenantId: uuid("tenant_id").notNull(),
    id: uuid("id").notNull(),
    description: text("description").notNull(),
    externalRef: text("external_ref"),
    entryCount: integer("entry_count").notNull(),
    reversesTxId: uuid("reverses_tx_id"),
    recordedByUserId: uuid("recorded_by_user_id"),
    recordedByActor: text("recorded_by_actor"),
    createdAt: timestamp("created_at", { withTimezone: true, mode: "string" }).notNull(),
  },
  (t) => [primaryKey({ columns: [t.tenantId, t.id] })],
);

export const ledgerEntries = pgTable(
  "ledger_entries",
  {
    tenantId: uuid("tenant_id").notNull(),
    id: uuid("id").notNull(),
    transactionId: uuid("transaction_id").notNull(),
    accountId: uuid("account_id").notNull(),
    amountMinor: bigint("amount_minor", { mode: "bigint" }).notNull(),
    currency: text("currency").notNull(),
    createdAt: timestamp("created_at", { withTimezone: true, mode: "string" }).notNull(),
  },
  (t) => [primaryKey({ columns: [t.tenantId, t.id] })],
);

export const proposals = pgTable(
  "proposals",
  {
    tenantId: uuid("tenant_id").notNull(),
    id: uuid("id").notNull(),
    customerCode: text("customer_code").notNull(),
    title: text("title").notNull(),
    notes: text("notes"),
    status: text("status").notNull(),
    version: integer("version").notNull(),
    totalMinor: bigint("total_minor", { mode: "bigint" }).notNull(),
    creditedMinor: bigint("credited_minor", { mode: "bigint" }).notNull(),
    createdBy: uuid("created_by").notNull(),
    createdAt: timestamp("created_at", { withTimezone: true, mode: "string" }).notNull(),
    updatedAt: timestamp("updated_at", { withTimezone: true, mode: "string" }).notNull(),
  },
  (t) => [primaryKey({ columns: [t.tenantId, t.id] })],
);

export const proposalLines = pgTable(
  "proposal_lines",
  {
    tenantId: uuid("tenant_id").notNull(),
    id: uuid("id").notNull(),
    proposalId: uuid("proposal_id").notNull(),
    position: integer("position").notNull(),
    description: text("description").notNull(),
    qtyFixed4: bigint("qty_fixed4", { mode: "bigint" }).notNull(),
    unitPriceMinor: bigint("unit_price_minor", { mode: "bigint" }).notNull(),
    lineTotalMinor: bigint("line_total_minor", { mode: "bigint" }).notNull(),
    internalCostMinor: bigint("internal_cost_minor", { mode: "bigint" }),
    marginNotes: text("margin_notes"),
    createdAt: timestamp("created_at", { withTimezone: true, mode: "string" }).notNull(),
  },
  (t) => [primaryKey({ columns: [t.tenantId, t.id] })],
);

export const proposalShares = pgTable(
  "proposal_shares",
  {
    tenantId: uuid("tenant_id").notNull(),
    id: uuid("id").notNull(),
    proposalId: uuid("proposal_id").notNull(),
    tokenHash: text("token_hash").notNull(),
    expiresAt: timestamp("expires_at", { withTimezone: true, mode: "string" }),
    revokedAt: timestamp("revoked_at", { withTimezone: true, mode: "string" }),
    createdBy: uuid("created_by").notNull(),
    createdAt: timestamp("created_at", { withTimezone: true, mode: "string" }).notNull(),
  },
  (t) => [primaryKey({ columns: [t.tenantId, t.id] })],
);

export const creditAdjustments = pgTable(
  "credit_adjustments",
  {
    tenantId: uuid("tenant_id").notNull(),
    id: uuid("id").notNull(),
    proposalId: uuid("proposal_id").notNull(),
    amountMinor: bigint("amount_minor", { mode: "bigint" }).notNull(),
    reason: text("reason").notNull(),
    supersedesId: uuid("supersedes_id"),
    createdBy: uuid("created_by").notNull(),
    createdAt: timestamp("created_at", { withTimezone: true, mode: "string" }).notNull(),
  },
  (t) => [primaryKey({ columns: [t.tenantId, t.id] })],
);

export const exportBatches = pgTable(
  "export_batches",
  {
    tenantId: uuid("tenant_id").notNull(),
    id: uuid("id").notNull(),
    batchCode: text("batch_code").notNull(),
    sealedAt: timestamp("sealed_at", { withTimezone: true, mode: "string" }),
    createdBy: uuid("created_by").notNull(),
    createdAt: timestamp("created_at", { withTimezone: true, mode: "string" }).notNull(),
  },
  (t) => [primaryKey({ columns: [t.tenantId, t.id] })],
);

export const exportBatchItems = pgTable(
  "export_batch_items",
  {
    tenantId: uuid("tenant_id").notNull(),
    exportBatchId: uuid("export_batch_id").notNull(),
    creditAdjustmentId: uuid("credit_adjustment_id").notNull(),
    createdAt: timestamp("created_at", { withTimezone: true, mode: "string" }).notNull(),
  },
  (t) => [primaryKey({ columns: [t.tenantId, t.exportBatchId, t.creditAdjustmentId] })],
);

export const commandReceipts = pgTable(
  "command_receipts",
  {
    tenantId: uuid("tenant_id").notNull(),
    id: uuid("id").notNull(),
    scopeKind: text("scope_kind").notNull(),
    principalKey: text("principal_key"),
    transitionName: text("transition_name").notNull(),
    idempotencyKey: text("idempotency_key").notNull(),
    fingerprintVersion: integer("fingerprint_version").notNull(),
    outcomeSchemaVersion: integer("outcome_schema_version").notNull(),
    requestFingerprint: text("request_fingerprint").notNull(),
    outcomeJson: jsonb("outcome_json").notNull(),
    createdAt: timestamp("created_at", { withTimezone: true, mode: "string" }).notNull(),
  },
  (t) => [primaryKey({ columns: [t.tenantId, t.id] })],
);

export const outboxMessages = pgTable(
  "outbox_messages",
  {
    tenantId: uuid("tenant_id").notNull(),
    id: uuid("id").defaultRandom().notNull(),
    topic: text("topic").notNull(),
    payloadJson: jsonb("payload_json").notNull(),
    status: text("status").default("pending").notNull(),
    attempts: integer("attempts").default(0).notNull(),
    availableAt: timestamp("available_at", { withTimezone: true, mode: "string" })
      .defaultNow()
      .notNull(),
    deliveredAt: timestamp("delivered_at", { withTimezone: true, mode: "string" }),
    createdAt: timestamp("created_at", { withTimezone: true, mode: "string" })
      .defaultNow()
      .notNull(),
  },
  (t) => [primaryKey({ columns: [t.tenantId, t.id] })],
);

export const webhookEvents = pgTable("webhook_events", {
  id: uuid("id").primaryKey(),
  provider: text("provider").notNull(),
  eventId: text("event_id").notNull(),
  payloadJson: jsonb("payload_json").notNull(),
  receivedAt: timestamp("received_at", { withTimezone: true, mode: "string" }).notNull(),
});

export const systemAccessLog = pgTable(
  "system_access_log",
  {
    tenantId: uuid("tenant_id").notNull(),
    id: uuid("id").notNull(),
    actor: text("actor").notNull(),
    reason: text("reason").notNull(),
    enteredAt: timestamp("entered_at", { withTimezone: true, mode: "string" }).notNull(),
  },
  (t) => [primaryKey({ columns: [t.tenantId, t.id] })],
);

export const drizzleSchema = {
  users,
  tenants,
  tenantMembers,
  tenantInvitations,
  currencies,
  ledgerAccounts,
  ledgerTransactions,
  ledgerEntries,
  proposals,
  proposalLines,
  creditAdjustments,
  exportBatches,
  exportBatchItems,
  commandReceipts,
  outboxMessages,
  webhookEvents,
  systemAccessLog,
};
