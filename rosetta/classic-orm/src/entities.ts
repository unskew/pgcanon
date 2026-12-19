/**
 * Core invariant: Complete 17-table TypeORM `EntitySchema` declarations for
 * Rosetta Baseline 1 (`classic-orm` / TypeORM, sharing SQL migrations `0001`–`0004`
 * with `synchronize: false`).
 */

import { EntitySchema } from "typeorm";

export const UserEntity = new EntitySchema({
  name: "User",
  tableName: "users",
  columns: {
    id: { type: "uuid", primary: true },
    email: { type: "text" },
    name: { type: "text" },
    created_at: { type: "timestamptz" },
  },
});

export const TenantEntity = new EntitySchema({
  name: "Tenant",
  tableName: "tenants",
  columns: {
    id: { type: "uuid", primary: true },
    name: { type: "text" },
    owner_count: { type: "int" },
    created_at: { type: "timestamptz" },
  },
});

export const TenantMemberEntity = new EntitySchema({
  name: "TenantMember",
  tableName: "tenant_members",
  columns: {
    tenant_id: { type: "uuid", primary: true },
    user_id: { type: "uuid", primary: true },
    role: { type: "text" },
    created_at: { type: "timestamptz" },
  },
});

export const TenantInvitationEntity = new EntitySchema({
  name: "TenantInvitation",
  tableName: "tenant_invitations",
  columns: {
    tenant_id: { type: "uuid", primary: true },
    id: { type: "uuid", primary: true },
    token_hash: { type: "text" },
    email: { type: "text" },
    role: { type: "text" },
    status: { type: "text" },
    expires_at: { type: "timestamptz" },
    accepted_at: { type: "timestamptz", nullable: true },
    created_by: { type: "uuid" },
    created_at: { type: "timestamptz" },
  },
});

export const CurrencyEntity = new EntitySchema({
  name: "Currency",
  tableName: "currencies",
  columns: {
    code: { type: "text", primary: true },
    minor_unit: { type: "int" },
    name: { type: "text" },
  },
});

export const LedgerAccountEntity = new EntitySchema({
  name: "LedgerAccount",
  tableName: "ledger_accounts",
  columns: {
    tenant_id: { type: "uuid", primary: true },
    id: { type: "uuid", primary: true },
    code: { type: "text" },
    name: { type: "text" },
    type: { type: "text" },
    currency: { type: "text" },
    archived_at: { type: "timestamptz", nullable: true },
    created_at: { type: "timestamptz" },
  },
});

export const LedgerTransactionEntity = new EntitySchema({
  name: "LedgerTransaction",
  tableName: "ledger_transactions",
  columns: {
    tenant_id: { type: "uuid", primary: true },
    id: { type: "uuid", primary: true },
    description: { type: "text" },
    external_ref: { type: "text", nullable: true },
    entry_count: { type: "int" },
    reverses_tx_id: { type: "uuid", nullable: true },
    recorded_by_user_id: { type: "uuid", nullable: true },
    recorded_by_actor: { type: "text", nullable: true },
    created_at: { type: "timestamptz" },
  },
});

export const LedgerEntryEntity = new EntitySchema({
  name: "LedgerEntry",
  tableName: "ledger_entries",
  columns: {
    tenant_id: { type: "uuid", primary: true },
    id: { type: "uuid", primary: true },
    transaction_id: { type: "uuid" },
    account_id: { type: "uuid" },
    amount_minor: { type: "bigint" },
    currency: { type: "text" },
    created_at: { type: "timestamptz" },
  },
});

export const ProposalEntity = new EntitySchema({
  name: "Proposal",
  tableName: "proposals",
  columns: {
    tenant_id: { type: "uuid", primary: true },
    id: { type: "uuid", primary: true },
    customer_code: { type: "text" },
    title: { type: "text" },
    notes: { type: "text", nullable: true },
    status: { type: "text" },
    version: { type: "int" },
    total_minor: { type: "bigint" },
    credited_minor: { type: "bigint" },
    created_by: { type: "uuid" },
    created_at: { type: "timestamptz" },
    updated_at: { type: "timestamptz" },
  },
});

export const ProposalLineEntity = new EntitySchema({
  name: "ProposalLine",
  tableName: "proposal_lines",
  columns: {
    tenant_id: { type: "uuid", primary: true },
    id: { type: "uuid", primary: true },
    proposal_id: { type: "uuid" },
    position: { type: "int" },
    description: { type: "text" },
    qty_fixed4: { type: "bigint" },
    unit_price_minor: { type: "bigint" },
    line_total_minor: { type: "bigint" },
    internal_cost_minor: { type: "bigint", nullable: true },
    margin_notes: { type: "text", nullable: true },
    created_at: { type: "timestamptz" },
  },
});

export const ProposalShareEntity = new EntitySchema({
  name: "ProposalShare",
  tableName: "proposal_shares",
  columns: {
    tenant_id: { type: "uuid", primary: true },
    id: { type: "uuid", primary: true },
    proposal_id: { type: "uuid" },
    token_hash: { type: "text" },
    expires_at: { type: "timestamptz", nullable: true },
    revoked_at: { type: "timestamptz", nullable: true },
    created_by: { type: "uuid" },
    created_at: { type: "timestamptz" },
  },
});

export const CreditAdjustmentEntity = new EntitySchema({
  name: "CreditAdjustment",
  tableName: "credit_adjustments",
  columns: {
    tenant_id: { type: "uuid", primary: true },
    id: { type: "uuid", primary: true },
    proposal_id: { type: "uuid" },
    amount_minor: { type: "bigint" },
    reason: { type: "text" },
    supersedes_id: { type: "uuid", nullable: true },
    created_by: { type: "uuid" },
    created_at: { type: "timestamptz" },
  },
});

export const ExportBatchEntity = new EntitySchema({
  name: "ExportBatch",
  tableName: "export_batches",
  columns: {
    tenant_id: { type: "uuid", primary: true },
    id: { type: "uuid", primary: true },
    batch_code: { type: "text" },
    sealed_at: { type: "timestamptz", nullable: true },
    created_by: { type: "uuid" },
    created_at: { type: "timestamptz" },
  },
});

export const ExportBatchItemEntity = new EntitySchema({
  name: "ExportBatchItem",
  tableName: "export_batch_items",
  columns: {
    tenant_id: { type: "uuid", primary: true },
    export_batch_id: { type: "uuid", primary: true },
    credit_adjustment_id: { type: "uuid", primary: true },
    created_at: { type: "timestamptz" },
  },
});

export const CommandReceiptEntity = new EntitySchema({
  name: "CommandReceipt",
  tableName: "command_receipts",
  columns: {
    tenant_id: { type: "uuid", primary: true },
    id: { type: "uuid", primary: true },
    scope_kind: { type: "text" },
    principal_key: { type: "text", nullable: true },
    transition_name: { type: "text" },
    idempotency_key: { type: "text" },
    fingerprint_version: { type: "int" },
    outcome_schema_version: { type: "int" },
    request_fingerprint: { type: "text" },
    outcome_json: { type: "jsonb" },
    created_at: { type: "timestamptz" },
  },
});

export const OutboxMessageEntity = new EntitySchema({
  name: "OutboxMessage",
  tableName: "outbox_messages",
  columns: {
    tenant_id: { type: "uuid", primary: true },
    id: { type: "uuid", primary: true },
    topic: { type: "text" },
    payload_json: { type: "jsonb" },
    status: { type: "text" },
    attempts: { type: "int" },
    available_at: { type: "timestamptz" },
    delivered_at: { type: "timestamptz", nullable: true },
    created_at: { type: "timestamptz" },
  },
});

export const WebhookEventEntity = new EntitySchema({
  name: "WebhookEvent",
  tableName: "webhook_events",
  columns: {
    id: { type: "uuid", primary: true },
    provider: { type: "text" },
    event_id: { type: "text" },
    payload_json: { type: "jsonb" },
    received_at: { type: "timestamptz" },
  },
});

export const SystemAccessLogEntity = new EntitySchema({
  name: "SystemAccessLog",
  tableName: "system_access_log",
  columns: {
    tenant_id: { type: "uuid", primary: true },
    id: { type: "uuid", primary: true },
    actor: { type: "text" },
    reason: { type: "text" },
    entered_at: { type: "timestamptz" },
  },
});

export const allOrmEntities = [
  UserEntity,
  TenantEntity,
  TenantMemberEntity,
  TenantInvitationEntity,
  CurrencyEntity,
  LedgerAccountEntity,
  LedgerTransactionEntity,
  LedgerEntryEntity,
  ProposalEntity,
  ProposalLineEntity,
  CreditAdjustmentEntity,
  ExportBatchEntity,
  ExportBatchItemEntity,
  CommandReceiptEntity,
  OutboxMessageEntity,
  WebhookEventEntity,
  SystemAccessLogEntity,
];
