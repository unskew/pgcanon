/**
 * Core invariant: Modules B (ledger + receipts) and C (proposals + credits +
 * export batches) table definitions (9 Iteration 0b tables) matching `0003` and `0004`.
 */

import { col, defineTable } from "@pgcanon/kernel";

export const ledgerAndProposalTables = {
  ledger_accounts: defineTable("ledger_accounts", {
    scope: { kind: "tenant" },
    lifecycle: { kind: "softArchivable", archivedAtColumn: "archived_at" },
    columns: {
      tenant_id: col.uuid(),
      id: col.uuid().default(),
      code: col.text(),
      name: col.text(),
      type: col.enum("asset", "liability", "equity", "revenue", "expense"),
      currency: col.text(),
      archived_at: col.timestamptz().nullable(),
      created_at: col.timestamptz().default(),
    },
    primaryKey: ["tenant_id", "id"],
    grants: {
      app_web: { select: true, insert: true, update: ["code", "name", "archived_at"] },
      app_worker: { select: true, update: ["id"] },
      invariant_owner: { select: true, update: ["id"] },
      purge_owner: { select: true, delete: true },
    },
    foreignKeys: [
      {
        name: "ledger_accounts_tenant_fk",
        columns: ["tenant_id"],
        referencesTable: "tenants",
        referencesColumns: ["id"],
        onDelete: "RESTRICT",
      },
      {
        name: "ledger_accounts_currency_fk",
        columns: ["currency"],
        referencesTable: "currencies",
        referencesColumns: ["code"],
        onDelete: "RESTRICT",
      },
    ],
    uniques: [
      {
        name: "ledger_accounts_tenant_id_currency_unique",
        columns: ["tenant_id", "id", "currency"],
      },
    ],
    checks: [
      { name: "ledger_accounts_code_nonempty" },
      { name: "ledger_accounts_name_nonempty" },
      { name: "ledger_accounts_type_check" },
    ],
    indexes: [
      {
        name: "ledger_accounts_active_code_unique",
        columns: ["tenant_id", "code"],
        unique: true,
        where: "archived_at IS NULL",
      },
      {
        name: "idx_ledger_accounts_tenant_active",
        columns: ["tenant_id", "code"],
        where: "archived_at IS NULL",
      },
    ],
  }),

  ledger_transactions: defineTable("ledger_transactions", {
    scope: { kind: "tenant" },
    lifecycle: { kind: "appendOnly" },
    columns: {
      tenant_id: col.uuid(),
      id: col.uuid().default(),
      description: col.text(),
      external_ref: col.text().nullable(),
      description_tsv: col.tsvector().generated().nullable(),
      entry_count: col.integer(),
      reverses_tx_id: col.uuid().nullable(),
      recorded_by_user_id: col.uuid().nullable(),
      recorded_by_actor: col.text().nullable(),
      created_at: col.timestamptz().default(),
    },
    primaryKey: ["tenant_id", "id"],
    grants: {
      app_web: { select: true, insert: true },
      app_worker: { select: true, insert: true },
      invariant_owner: { select: true, update: ["id"] },
      search_owner: { select: ["tenant_id", "id", "description_tsv", "created_at"] },
      purge_owner: { select: true, delete: true },
    },
    foreignKeys: [
      {
        name: "ledger_transactions_tenant_fk",
        columns: ["tenant_id"],
        referencesTable: "tenants",
        referencesColumns: ["id"],
        onDelete: "RESTRICT",
      },
      {
        name: "ledger_transactions_user_fk",
        columns: ["recorded_by_user_id"],
        referencesTable: "users",
        referencesColumns: ["id"],
        onDelete: "RESTRICT",
      },
      {
        name: "ledger_transactions_reverses_fk",
        columns: ["tenant_id", "reverses_tx_id"],
        referencesTable: "ledger_transactions",
        referencesColumns: ["tenant_id", "id"],
        onDelete: "RESTRICT",
      },
    ],
    uniques: [
      {
        name: "ledger_transactions_tenant_external_ref_unique",
        columns: ["tenant_id", "external_ref"],
      },
      {
        name: "ledger_transactions_tenant_reverses_unique",
        columns: ["tenant_id", "reverses_tx_id"],
      },
    ],
    checks: [
      { name: "ledger_transactions_description_nonempty" },
      { name: "ledger_transactions_external_ref_nonempty" },
      { name: "ledger_transactions_entry_count_min" },
      { name: "ledger_transactions_actor_nonempty" },
      { name: "ledger_transactions_actor_xor" },
    ],
    indexes: [
      {
        name: "idx_ledger_transactions_tenant_created_id",
        columns: ["tenant_id", "created_at", "id"],
      },
      {
        name: "idx_ledger_transactions_description_gin",
        columns: ["description_tsv"],
        using: "gin",
      },
    ],
    triggers: [
      {
        name: "ledger_transactions_forbid_mutation",
        functionName: "app.forbid_mutation",
        timing: "BEFORE",
        events: ["UPDATE", "DELETE"],
        raisedConstraints: ["ledger_transactions_append_only"],
      },
      {
        name: "ledger_transactions_forbid_truncate",
        functionName: "app.forbid_mutation",
        timing: "BEFORE",
        events: ["TRUNCATE"],
        raisedConstraints: ["ledger_transactions_append_only"],
      },
      {
        name: "ledger_transactions_entry_count_seal",
        functionName: "app.verify_ledger_tx_entry_count_deferred",
        timing: "AFTER",
        events: ["INSERT"],
        deferrable: "DEFERRED",
        raisedConstraints: ["ledger_transactions_entry_count_seal"],
      },
    ],
  }),

  ledger_entries: defineTable("ledger_entries", {
    scope: { kind: "tenant" },
    lifecycle: { kind: "appendOnly" },
    columns: {
      tenant_id: col.uuid(),
      id: col.uuid().default(),
      transaction_id: col.uuid(),
      account_id: col.uuid(),
      amount_minor: col.bigint(),
      currency: col.text(),
      created_at: col.timestamptz().default(),
    },
    primaryKey: ["tenant_id", "id"],
    grants: {
      app_web: { select: true, insert: true },
      app_worker: { select: true, insert: true },
      invariant_owner: { select: true },
      purge_owner: { select: true, delete: true },
    },
    foreignKeys: [
      {
        name: "ledger_entries_tx_fk",
        columns: ["tenant_id", "transaction_id"],
        referencesTable: "ledger_transactions",
        referencesColumns: ["tenant_id", "id"],
        onDelete: "RESTRICT",
      },
      {
        name: "ledger_entries_account_currency_fk",
        columns: ["tenant_id", "account_id", "currency"],
        referencesTable: "ledger_accounts",
        referencesColumns: ["tenant_id", "id", "currency"],
        onDelete: "RESTRICT",
      },
    ],
    checks: [{ name: "ledger_entries_nonzero" }],
    indexes: [
      { name: "idx_ledger_entries_tenant_tx", columns: ["tenant_id", "transaction_id", "id"] },
      {
        name: "idx_ledger_entries_tenant_account_created",
        columns: ["tenant_id", "account_id", "created_at", "id"],
      },
    ],
    triggers: [
      {
        name: "ledger_entries_archived_account_guard",
        functionName: "app.guard_ledger_entry_active_account",
        timing: "BEFORE",
        events: ["INSERT"],
        raisedConstraints: ["ledger_entries_archived_account"],
      },
      {
        name: "ledger_entries_zero_sum_and_seal",
        functionName: "app.verify_ledger_entries_batch",
        timing: "AFTER",
        events: ["INSERT"],
        raisedConstraints: [
          "ledger_entries_min_legs",
          "ledger_entries_zero_sum",
          "ledger_entries_tx_sealed",
        ],
      },
      {
        name: "ledger_entries_forbid_mutation",
        functionName: "app.forbid_mutation",
        timing: "BEFORE",
        events: ["UPDATE", "DELETE"],
        raisedConstraints: ["ledger_entries_append_only"],
      },
      {
        name: "ledger_entries_forbid_truncate",
        functionName: "app.forbid_mutation",
        timing: "BEFORE",
        events: ["TRUNCATE"],
        raisedConstraints: ["ledger_entries_append_only"],
      },
    ],
  }),

  command_receipts: defineTable("command_receipts", {
    scope: { kind: "tenant", polymorphicReceipts: true },
    lifecycle: {
      kind: "appendOnlyWithRetention",
      minAgeDays: 30,
      actor: "job:receipt-retention",
      ageColumn: "created_at",
      pruneFunction: "app.prune_command_receipts",
    },
    columns: {
      tenant_id: col.uuid(),
      id: col.uuid().default(),
      scope_kind: col.text(),
      principal_key: col.text().nullable(),
      transition_name: col.text(),
      idempotency_key: col.text(),
      command_fingerprint: col.text(),
      fingerprint_version: col.integer().default(),
      outcome_schema_version: col.integer().default(),
      outcome_json: col.jsonb(),
      created_at: col.timestamptz().default(),
    },
    primaryKey: ["tenant_id", "id"],
    grants: {
      app_web: { select: true, insert: true },
      app_worker: { select: true, insert: true },
      retention_owner: { select: true, delete: true },
      purge_owner: { select: true, delete: true },
    },
    foreignKeys: [
      {
        name: "command_receipts_tenant_fk",
        columns: ["tenant_id"],
        referencesTable: "tenants",
        referencesColumns: ["id"],
        onDelete: "RESTRICT",
      },
    ],
    uniques: [
      {
        name: "command_receipts_idempotency_unique",
        columns: ["tenant_id", "scope_kind", "principal_key", "transition_name", "idempotency_key"],
        nullsNotDistinct: true,
      },
    ],
    checks: [
      { name: "command_receipts_scope_kind_check" },
      { name: "command_receipts_principal_nonempty" },
      { name: "command_receipts_transition_nonempty" },
      { name: "command_receipts_key_nonempty" },
      { name: "command_receipts_fingerprint_hex" },
      { name: "command_receipts_fp_version_pos" },
      { name: "command_receipts_schema_version_pos" },
    ],
    indexes: [{ name: "idx_command_receipts_created_at", columns: ["created_at", "id"] }],
    triggers: [
      {
        name: "command_receipts_stamp_created_at",
        functionName: "app.stamp_command_receipt_created_at",
        timing: "BEFORE",
        events: ["INSERT"],
      },
      {
        name: "command_receipts_forbid_update",
        functionName: "app.forbid_mutation",
        timing: "BEFORE",
        events: ["UPDATE"],
        raisedConstraints: ["command_receipts_append_only"],
      },
      {
        name: "command_receipts_forbid_truncate",
        functionName: "app.forbid_mutation",
        timing: "BEFORE",
        events: ["TRUNCATE"],
        raisedConstraints: ["command_receipts_append_only"],
      },
      {
        name: "command_receipts_retention_delete",
        functionName: "app.guard_command_receipts_retention_delete",
        timing: "BEFORE",
        events: ["DELETE"],
        raisedConstraints: ["command_receipts_retention_guard"],
      },
    ],
  }),

  proposals: defineTable("proposals", {
    scope: { kind: "tenant", tokenPolicy: "share" },
    lifecycle: { kind: "mutable" },
    columns: {
      tenant_id: col.uuid(),
      id: col.uuid().default(),
      customer_code: col.text(),
      title: col.text(),
      notes: col.text().nullable(),
      status: col.enum("draft", "sent", "approved").default(),
      version: col.integer().default(),
      total_minor: col.bigint().default(),
      credited_minor: col.bigint().default(),
      share_token_hash: col.text().nullable().sensitive(),
      created_by: col.uuid(),
      created_at: col.timestamptz().default(),
      updated_at: col.timestamptz().default(),
    },
    primaryKey: ["tenant_id", "id"],
    grants: {
      app_web: {
        select: true,
        insert: [
          "tenant_id",
          "id",
          "customer_code",
          "title",
          "notes",
          "status",
          "version",
          "total_minor",
          "share_token_hash",
          "created_by",
        ],
        update: [
          "customer_code",
          "title",
          "notes",
          "status",
          "version",
          "total_minor",
          "share_token_hash",
          "updated_at",
        ],
      },
      app_worker: { select: true },
      invariant_owner: { select: true, update: ["credited_minor"] },
      purge_owner: { select: true, delete: true },
    },
    foreignKeys: [
      {
        name: "proposals_tenant_fk",
        columns: ["tenant_id"],
        referencesTable: "tenants",
        referencesColumns: ["id"],
        onDelete: "RESTRICT",
      },
      {
        name: "proposals_created_by_fk",
        columns: ["created_by"],
        referencesTable: "users",
        referencesColumns: ["id"],
        onDelete: "RESTRICT",
      },
    ],
    uniques: [
      { name: "proposals_tenant_share_token_unique", columns: ["tenant_id", "share_token_hash"] },
    ],
    checks: [
      { name: "proposals_customer_code_nonempty" },
      { name: "proposals_title_nonempty" },
      { name: "proposals_status_check" },
      { name: "proposals_version_pos" },
      { name: "proposals_total_minor_nonneg" },
      { name: "proposals_credited_minor_nonneg" },
      { name: "proposals_share_token_hex" },
      { name: "proposals_credited_le_total" },
    ],
    indexes: [
      {
        name: "idx_proposals_share_token_hash",
        columns: ["share_token_hash"],
        where: "share_token_hash IS NOT NULL",
      },
    ],
    triggers: [
      {
        name: "proposals_state_machine",
        functionName: "app.enforce_proposal_state_machine",
        timing: "BEFORE",
        events: ["INSERT", "UPDATE"],
        raisedConstraints: ["proposals_state_machine", "proposals_frozen_after_draft"],
      },
    ],
  }),

  proposal_lines: defineTable("proposal_lines", {
    scope: { kind: "tenant", tokenPolicy: "share" },
    lifecycle: { kind: "mutable" },
    columns: {
      tenant_id: col.uuid(),
      id: col.uuid().default(),
      proposal_id: col.uuid(),
      position: col.integer(),
      description: col.text(),
      qty_fixed4: col.bigint(),
      unit_price_minor: col.bigint(),
      line_total_minor: col.bigint(),
      internal_cost_minor: col
        .bigint()
        .nullable()
        .visibleTo(["tenant:owner", "tenant:member"] as const),
      margin_notes: col
        .text()
        .nullable()
        .visibleTo(["tenant:owner", "tenant:member"] as const),
      created_at: col.timestamptz().default(),
    },
    primaryKey: ["tenant_id", "id"],
    grants: {
      app_web: {
        select: true,
        insert: true,
        update: [
          "position",
          "description",
          "qty_fixed4",
          "unit_price_minor",
          "line_total_minor",
          "internal_cost_minor",
          "margin_notes",
        ],
        delete: true,
      },
      app_worker: { select: true },
      purge_owner: { select: true, delete: true },
    },
    foreignKeys: [
      {
        name: "proposal_lines_proposal_fk",
        columns: ["tenant_id", "proposal_id"],
        referencesTable: "proposals",
        referencesColumns: ["tenant_id", "id"],
        onDelete: "RESTRICT",
      },
    ],
    uniques: [
      {
        name: "proposal_lines_position_unique",
        columns: ["tenant_id", "proposal_id", "position"],
        deferrable: "IMMEDIATE",
      },
    ],
    checks: [
      { name: "proposal_lines_position_pos" },
      { name: "proposal_lines_description_nonempty" },
      { name: "proposal_lines_qty_pos" },
      { name: "proposal_lines_price_nonneg" },
      { name: "proposal_lines_total_nonneg" },
      { name: "proposal_lines_internal_cost_nonneg" },
    ],
    indexes: [
      {
        name: "idx_proposal_lines_tenant_proposal_pos",
        columns: ["tenant_id", "proposal_id", "position"],
      },
    ],
    triggers: [
      {
        name: "proposal_lines_draft_parent_guard",
        functionName: "app.guard_proposal_line_parent_draft",
        timing: "BEFORE",
        events: ["INSERT", "UPDATE", "DELETE"],
        raisedConstraints: ["proposal_lines_parent_not_draft"],
      },
    ],
  }),

  export_batches: defineTable("export_batches", {
    scope: { kind: "tenant" },
    lifecycle: { kind: "mutable" },
    columns: {
      tenant_id: col.uuid(),
      id: col.uuid().default(),
      batch_code: col.text(),
      sealed_at: col.timestamptz().nullable(),
      created_by: col.uuid(),
      created_at: col.timestamptz().default(),
    },
    primaryKey: ["tenant_id", "id"],
    grants: {
      app_web: { select: true, insert: true, update: ["sealed_at"] },
      app_worker: { select: true },
      invariant_owner: { select: true, update: ["id"] },
      purge_owner: { select: true, delete: true },
    },
    foreignKeys: [
      {
        name: "export_batches_tenant_fk",
        columns: ["tenant_id"],
        referencesTable: "tenants",
        referencesColumns: ["id"],
        onDelete: "RESTRICT",
      },
      {
        name: "export_batches_created_by_fk",
        columns: ["created_by"],
        referencesTable: "users",
        referencesColumns: ["id"],
        onDelete: "RESTRICT",
      },
    ],
    uniques: [{ name: "export_batches_tenant_code_unique", columns: ["tenant_id", "batch_code"] }],
    checks: [{ name: "export_batches_code_nonempty" }],
    triggers: [
      {
        name: "export_batches_seal_once",
        functionName: "app.guard_export_batch_seal_once",
        timing: "BEFORE",
        events: ["UPDATE"],
        raisedConstraints: ["export_batches_already_sealed"],
      },
    ],
  }),

  credit_adjustments: defineTable("credit_adjustments", {
    scope: { kind: "tenant" },
    lifecycle: { kind: "appendOnly" },
    columns: {
      tenant_id: col.uuid(),
      id: col.uuid().default(),
      proposal_id: col.uuid(),
      amount_minor: col.bigint(),
      reason: col.text(),
      supersedes_id: col.uuid().nullable(),
      created_by: col.uuid(),
      created_at: col.timestamptz().default(),
    },
    primaryKey: ["tenant_id", "id"],
    grants: {
      app_web: { select: true, insert: true },
      app_worker: { select: true },
      invariant_owner: { select: true },
      purge_owner: { select: true, delete: true },
    },
    foreignKeys: [
      {
        name: "credit_adjustments_proposal_fk",
        columns: ["tenant_id", "proposal_id"],
        referencesTable: "proposals",
        referencesColumns: ["tenant_id", "id"],
        onDelete: "RESTRICT",
      },
      {
        name: "credit_adjustments_supersedes_fk",
        columns: ["tenant_id", "proposal_id", "supersedes_id"],
        referencesTable: "credit_adjustments",
        referencesColumns: ["tenant_id", "proposal_id", "id"],
        onDelete: "RESTRICT",
      },
      {
        name: "credit_adjustments_created_by_fk",
        columns: ["created_by"],
        referencesTable: "users",
        referencesColumns: ["id"],
        onDelete: "RESTRICT",
      },
    ],
    uniques: [
      {
        name: "credit_adjustments_tenant_proposal_id_unique",
        columns: ["tenant_id", "proposal_id", "id"],
      },
      {
        name: "credit_adjustments_tenant_supersedes_unique",
        columns: ["tenant_id", "supersedes_id"],
      },
    ],
    checks: [
      { name: "credit_adjustments_amount_pos" },
      { name: "credit_adjustments_reason_nonempty" },
      { name: "credit_adjustments_not_self_supersede" },
    ],
    indexes: [
      {
        name: "idx_credit_adjustments_tenant_proposal",
        columns: ["tenant_id", "proposal_id", "created_at", "id"],
      },
    ],
    triggers: [
      {
        name: "credit_adjustments_sync_credited_minor",
        functionName: "app.sync_proposal_credited_minor",
        timing: "AFTER",
        events: ["INSERT"],
        raisedConstraints: ["credit_adjustments_proposal_status"],
      },
      {
        name: "credit_adjustments_forbid_mutation",
        functionName: "app.forbid_mutation",
        timing: "BEFORE",
        events: ["UPDATE", "DELETE"],
        raisedConstraints: ["credit_adjustments_append_only"],
      },
      {
        name: "credit_adjustments_forbid_truncate",
        functionName: "app.forbid_mutation",
        timing: "BEFORE",
        events: ["TRUNCATE"],
        raisedConstraints: ["credit_adjustments_append_only"],
      },
    ],
  }),

  export_batch_items: defineTable("export_batch_items", {
    scope: { kind: "tenant" },
    lifecycle: { kind: "appendOnly" },
    columns: {
      tenant_id: col.uuid(),
      id: col.uuid().default(),
      export_batch_id: col.uuid(),
      credit_adjustment_id: col.uuid(),
      created_at: col.timestamptz().default(),
    },
    primaryKey: ["tenant_id", "id"],
    grants: {
      app_web: { select: true, insert: true },
      app_worker: { select: true },
      purge_owner: { select: true, delete: true },
    },
    foreignKeys: [
      {
        name: "export_batch_items_batch_fk",
        columns: ["tenant_id", "export_batch_id"],
        referencesTable: "export_batches",
        referencesColumns: ["tenant_id", "id"],
        onDelete: "RESTRICT",
      },
      {
        name: "export_batch_items_adjustment_fk",
        columns: ["tenant_id", "credit_adjustment_id"],
        referencesTable: "credit_adjustments",
        referencesColumns: ["tenant_id", "id"],
        onDelete: "RESTRICT",
      },
    ],
    uniques: [
      {
        name: "export_batch_items_tenant_adjustment_unique",
        columns: ["tenant_id", "credit_adjustment_id"],
      },
    ],
    indexes: [
      { name: "idx_export_batch_items_tenant_batch", columns: ["tenant_id", "export_batch_id"] },
    ],
    triggers: [
      {
        name: "export_batch_items_unsealed_batch_guard",
        functionName: "app.guard_export_batch_item_unsealed",
        timing: "BEFORE",
        events: ["INSERT"],
        raisedConstraints: ["export_batch_items_batch_sealed"],
      },
      {
        name: "export_batch_items_forbid_mutation",
        functionName: "app.forbid_mutation",
        timing: "BEFORE",
        events: ["UPDATE", "DELETE"],
        raisedConstraints: ["export_batch_items_append_only"],
      },
      {
        name: "export_batch_items_forbid_truncate",
        functionName: "app.forbid_mutation",
        timing: "BEFORE",
        events: ["TRUNCATE"],
        raisedConstraints: ["export_batch_items_append_only"],
      },
    ],
  }),
} as const;
