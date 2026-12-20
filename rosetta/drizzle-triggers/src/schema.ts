/**
 * Core invariant: Complete 17-table Drizzle `pgTable` schema for the Anti-Todo
 * domain (Rosetta Baseline 2: well-engineered Drizzle + PL/pgSQL triggers +
 * catalog meta-tests, sharing the exact same SQL migrations `0001`–`0004`).
 */

import { relations } from "drizzle-orm";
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

export const usersRelations = relations(users, ({ many }) => ({
  memberships: many(tenantMembers),
  invitations: many(tenantInvitations),
}));

export const tenantsRelations = relations(tenants, ({ many }) => ({
  memberships: many(tenantMembers),
  invitations: many(tenantInvitations),
  systemAccessLogs: many(systemAccessLog),
}));

export const tenantMembersRelations = relations(tenantMembers, ({ one }) => ({
  user: one(users, {
    fields: [tenantMembers.userId],
    references: [users.id],
  }),
  tenant: one(tenants, {
    fields: [tenantMembers.tenantId],
    references: [tenants.id],
  }),
}));

export const tenantInvitationsRelations = relations(tenantInvitations, ({ one }) => ({
  user: one(users, {
    fields: [tenantInvitations.email],
    references: [users.email],
  }),
  tenant: one(tenants, {
    fields: [tenantInvitations.tenantId],
    references: [tenants.id],
  }),
}));

export const systemAccessLogRelations = relations(systemAccessLog, ({ one }) => ({
  tenant: one(tenants, {
    fields: [systemAccessLog.tenantId],
    references: [tenants.id],
  }),
}));

export const ledgerAccountsRelations = relations(ledgerAccounts, ({ many }) => ({
  entries: many(ledgerEntries),
}));

export const ledgerTransactionsRelations = relations(ledgerTransactions, ({ many }) => ({
  entries: many(ledgerEntries),
}));

export const ledgerEntriesRelations = relations(ledgerEntries, ({ one }) => ({
  transaction: one(ledgerTransactions, {
    fields: [ledgerEntries.tenantId, ledgerEntries.transactionId],
    references: [ledgerTransactions.tenantId, ledgerTransactions.id],
  }),
  account: one(ledgerAccounts, {
    fields: [ledgerEntries.tenantId, ledgerEntries.accountId],
    references: [ledgerAccounts.tenantId, ledgerAccounts.id],
  }),
}));

export const proposalsRelations = relations(proposals, ({ many }) => ({
  lines: many(proposalLines),
  credits: many(creditAdjustments),
}));

export const proposalLinesRelations = relations(proposalLines, ({ one }) => ({
  proposal: one(proposals, {
    fields: [proposalLines.tenantId, proposalLines.proposalId],
    references: [proposals.tenantId, proposals.id],
  }),
}));

export const creditAdjustmentsRelations = relations(creditAdjustments, ({ one }) => ({
  proposal: one(proposals, {
    fields: [creditAdjustments.tenantId, creditAdjustments.proposalId],
    references: [proposals.tenantId, proposals.id],
  }),
  batchItem: one(exportBatchItems, {
    fields: [creditAdjustments.tenantId, creditAdjustments.id],
    references: [exportBatchItems.tenantId, exportBatchItems.creditAdjustmentId],
  }),
}));

export const exportBatchesRelations = relations(exportBatches, ({ many }) => ({
  items: many(exportBatchItems),
}));

export const exportBatchItemsRelations = relations(exportBatchItems, ({ one }) => ({
  creditAdjustment: one(creditAdjustments, {
    fields: [exportBatchItems.tenantId, exportBatchItems.creditAdjustmentId],
    references: [creditAdjustments.tenantId, creditAdjustments.id],
  }),
  batch: one(exportBatches, {
    fields: [exportBatchItems.tenantId, exportBatchItems.exportBatchId],
    references: [exportBatches.tenantId, exportBatches.id],
  }),
}));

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
  usersRelations,
  tenantsRelations,
  tenantMembersRelations,
  tenantInvitationsRelations,
  systemAccessLogRelations,
  ledgerAccountsRelations,
  ledgerTransactionsRelations,
  ledgerEntriesRelations,
  proposalsRelations,
  proposalLinesRelations,
  creditAdjustmentsRelations,
  exportBatchesRelations,
  exportBatchItemsRelations,
};
