/**
 * Core invariant: Composes the complete 17-table Anti-Todo `Graph` across
 * phases (`defineGraph(tables).relations(...).invariants(...).roles(...).functions(...)
 * .views(...).policies(...)`), serving as the single declarative source of truth
 * for `emitCatalogGuards`, `verifySchema`, and Iterations 2–3 compilers.
 */

import { defineGraph } from "@pgcanon/kernel";
import { antiTodoPolicies } from "./policies.js";
import { ledgerAndProposalTables } from "./tables-ledger-proposals.js";
import { tenancyAndSystemTables } from "./tables-tenancy.js";

const DEFINER_SEARCH_PATH = ["pg_catalog", "app", "pg_temp"] as const;

export const antiTodoGraph = defineGraph({
  ...tenancyAndSystemTables,
  ...ledgerAndProposalTables,
})
  .relations({
    users: {
      memberships: {
        kind: "many",
        fromTable: "users",
        fromColumns: ["id"],
        toTable: "tenant_members",
        toColumns: ["user_id"],
      },
      invitationsByEmail: {
        kind: "many",
        fromTable: "users",
        fromColumns: ["email"],
        toTable: "tenant_invitations",
        toColumns: ["email"],
      },
    },
    tenants: {
      members: {
        kind: "many",
        fromTable: "tenants",
        fromColumns: ["id"],
        toTable: "tenant_members",
        toColumns: ["tenant_id"],
      },
      invitations: {
        kind: "many",
        fromTable: "tenants",
        fromColumns: ["id"],
        toTable: "tenant_invitations",
        toColumns: ["tenant_id"],
      },
      auditLogs: {
        kind: "many",
        fromTable: "tenants",
        fromColumns: ["id"],
        toTable: "system_access_log",
        toColumns: ["tenant_id"],
      },
    },
    tenant_invitations: {
      tenant: {
        kind: "one",
        fromTable: "tenant_invitations",
        fromColumns: ["tenant_id"],
        toTable: "tenants",
        toColumns: ["id"],
        innerJoinSafe: true,
      },
    },
    tenant_members: {
      tenant: {
        kind: "one",
        fromTable: "tenant_members",
        fromColumns: ["tenant_id"],
        toTable: "tenants",
        toColumns: ["id"],
        innerJoinSafe: true,
      },
      user: {
        kind: "one",
        fromTable: "tenant_members",
        fromColumns: ["user_id"],
        toTable: "users",
        toColumns: ["id"],
        innerJoinSafe: false, // tenant -> principal never INNER JOIN (user visibility differs)
      },
    },
    ledger_transactions: {
      entries: {
        kind: "many",
        fromTable: "ledger_transactions",
        fromColumns: ["tenant_id", "id"],
        toTable: "ledger_entries",
        toColumns: ["tenant_id", "transaction_id"],
      },
      reversesTx: {
        kind: "one",
        fromTable: "ledger_transactions",
        fromColumns: ["tenant_id", "reverses_tx_id"],
        toTable: "ledger_transactions",
        toColumns: ["tenant_id", "id"],
        innerJoinSafe: false,
      },
    },
    ledger_entries: {
      account: {
        kind: "one",
        fromTable: "ledger_entries",
        fromColumns: ["tenant_id", "account_id"],
        toTable: "ledger_accounts",
        toColumns: ["tenant_id", "id"],
        innerJoinSafe: true,
      },
    },
    proposals: {
      lines: {
        kind: "many",
        fromTable: "proposals",
        fromColumns: ["tenant_id", "id"],
        toTable: "proposal_lines",
        toColumns: ["tenant_id", "proposal_id"],
      },
      creditAdjustments: {
        kind: "many",
        fromTable: "proposals",
        fromColumns: ["tenant_id", "id"],
        toTable: "credit_adjustments",
        toColumns: ["tenant_id", "proposal_id"],
      },
    },
    credit_adjustments: {
      supersedes: {
        kind: "one",
        fromTable: "credit_adjustments",
        fromColumns: ["tenant_id", "proposal_id", "supersedes_id"],
        toTable: "credit_adjustments",
        toColumns: ["tenant_id", "proposal_id", "id"],
        innerJoinSafe: false,
      },
      exportItem: {
        kind: "one",
        fromTable: "credit_adjustments",
        fromColumns: ["tenant_id", "id"],
        toTable: "export_batch_items",
        toColumns: ["tenant_id", "credit_adjustment_id"],
        innerJoinSafe: false,
      },
    },
    export_batch_items: {
      batch: {
        kind: "one",
        fromTable: "export_batch_items",
        fromColumns: ["tenant_id", "export_batch_id"],
        toTable: "export_batches",
        toColumns: ["tenant_id", "id"],
        innerJoinSafe: true,
      },
    },
  })
  .invariants([
    {
      kind: "counterOnAnchor",
      name: "tenants_last_owner",
      anchorTable: "tenants",
      counterColumn: "owner_count",
      sourceTable: "tenant_members",
      ownerRole: "invariant_owner",
      triggerName: "tenant_members_sync_owner_count",
      constraintName: "tenants_last_owner",
      readPredicateSql: "owner_count - 1 >= 1",
      recomputeSql:
        "SELECT count(*)::int FROM public.tenant_members tm WHERE tm.tenant_id = tenants.id AND tm.role = 'owner'",
    },
    {
      kind: "states",
      table: "tenant_invitations",
      column: "status",
      initial: ["pending"],
      transitions: { pending: ["accepted", "revoked"], accepted: [], revoked: [] },
      freezeAfter: ["accepted", "revoked"],
      constraintName: "tenant_invitations_state_machine",
      triggerName: "tenant_invitations_state_machine",
    },
    {
      kind: "setInvariant",
      name: "ledger_double_entry_balance",
      table: "ledger_entries",
      triggerName: "ledger_entries_zero_sum_and_seal",
      constraintNames: [
        "ledger_entries_min_legs",
        "ledger_entries_zero_sum",
        "ledger_entries_tx_sealed",
      ],
      deferred: false,
    },
    {
      kind: "setInvariant",
      name: "ledger_header_entry_count_seal",
      table: "ledger_transactions",
      triggerName: "ledger_transactions_entry_count_seal",
      constraintNames: ["ledger_transactions_entry_count_seal"],
      deferred: true,
    },
    {
      kind: "states",
      table: "proposals",
      column: "status",
      initial: ["draft"],
      transitions: { draft: ["sent"], sent: ["approved"], approved: [] },
      freezeAfter: ["sent", "approved"],
      constraintName: "proposals_state_machine",
      triggerName: "proposals_state_machine",
    },
    {
      kind: "counterOnAnchor",
      name: "proposals_credit_cap",
      anchorTable: "proposals",
      counterColumn: "credited_minor",
      sourceTable: "credit_adjustments",
      ownerRole: "invariant_owner",
      triggerName: "credit_adjustments_sync_credited_minor",
      constraintName: "proposals_credited_le_total",
      readPredicateSql: "credited_minor + $amount <= total_minor",
      recomputeSql:
        "SELECT coalesce(sum(ca.amount_minor), 0)::bigint FROM public.credit_adjustments ca WHERE ca.tenant_id = proposals.tenant_id AND ca.proposal_id = proposals.id AND NOT EXISTS (SELECT 1 FROM public.credit_adjustments n WHERE n.tenant_id = ca.tenant_id AND n.proposal_id = ca.proposal_id AND n.supersedes_id = ca.id)",
    },
    {
      kind: "footprint",
      name: "export_batch_seal",
      anchor: "advisory:pgcanon:export_seal:<tenant_id>",
      covers: ["export_batches", "export_batch_items", "credit_adjustments"],
      errorCode: "nothingToSeal",
    },
  ])
  .roles([
    {
      name: "migrator",
      login: true,
      bypassRls: true,
      settings: {
        TimeZone: "UTC",
        DateStyle: "ISO, YMD",
        IntervalStyle: "iso_8601",
        bytea_output: "hex",
        extra_float_digits: "1",
      },
    },
    {
      name: "app_web",
      login: true,
      bypassRls: false,
      settings: {
        TimeZone: "UTC",
        DateStyle: "ISO, YMD",
        IntervalStyle: "iso_8601",
        bytea_output: "hex",
        extra_float_digits: "1",
        lock_timeout: "3s",
        statement_timeout: "10s",
        transaction_timeout: "30s",
        idle_in_transaction_session_timeout: "10s",
      },
    },
    {
      name: "app_worker",
      login: true,
      bypassRls: false,
      settings: {
        TimeZone: "UTC",
        DateStyle: "ISO, YMD",
        IntervalStyle: "iso_8601",
        bytea_output: "hex",
        extra_float_digits: "1",
        lock_timeout: "5s",
        statement_timeout: "30s",
        transaction_timeout: "60s",
        idle_in_transaction_session_timeout: "15s",
      },
    },
    { name: "invariant_owner", login: false, bypassRls: false },
    { name: "audit_writer", login: false, bypassRls: false },
    { name: "retention_owner", login: false, bypassRls: false },
    { name: "purge_owner", login: false, bypassRls: false },
    { name: "search_owner", login: false, bypassRls: true },
  ])
  .functions([
    {
      schema: "app",
      name: "enter_user",
      argTypes: ["uuid"],
      owner: "invariant_owner",
      securityDefiner: true,
      searchPath: DEFINER_SEARCH_PATH,
      executeRoles: ["app_web"],
    },
    {
      schema: "app",
      name: "enter_tenant_user",
      argTypes: ["uuid", "uuid", "text[]"],
      owner: "invariant_owner",
      securityDefiner: true,
      searchPath: DEFINER_SEARCH_PATH,
      executeRoles: ["app_web"],
    },
    {
      schema: "app",
      name: "enter_invitation",
      argTypes: ["uuid", "text"],
      owner: "invariant_owner",
      securityDefiner: true,
      searchPath: DEFINER_SEARCH_PATH,
      executeRoles: ["app_web"],
    },
    {
      schema: "app",
      name: "enter_share_token",
      argTypes: ["text"],
      owner: "invariant_owner",
      securityDefiner: true,
      searchPath: DEFINER_SEARCH_PATH,
      executeRoles: ["app_web"],
    },
    {
      schema: "app",
      name: "create_tenant",
      argTypes: ["text", "uuid"],
      owner: "invariant_owner",
      securityDefiner: true,
      searchPath: DEFINER_SEARCH_PATH,
      executeRoles: ["app_web"],
    },
    {
      schema: "app",
      name: "is_user_in_current_tenant",
      argTypes: ["uuid"],
      owner: "invariant_owner",
      securityDefiner: true,
      searchPath: DEFINER_SEARCH_PATH,
      executeRoles: ["app_web", "app_worker"],
    },
    {
      schema: "app",
      name: "enter_worker",
      argTypes: ["text"],
      owner: "migrator",
      securityDefiner: false,
      searchPath: DEFINER_SEARCH_PATH,
      executeRoles: ["app_worker"],
    },
    {
      schema: "app",
      name: "enter_tenant_system",
      argTypes: ["uuid", "text", "text"],
      owner: "audit_writer",
      securityDefiner: true,
      searchPath: DEFINER_SEARCH_PATH,
      executeRoles: ["app_worker"],
    },
    {
      schema: "app",
      name: "system_entry_proven",
      argTypes: [],
      owner: "audit_writer",
      securityDefiner: true,
      searchPath: DEFINER_SEARCH_PATH,
      executeRoles: ["app_worker"],
    },
    {
      schema: "app",
      name: "prune_webhook_events",
      argTypes: ["integer"],
      owner: "retention_owner",
      securityDefiner: true,
      searchPath: DEFINER_SEARCH_PATH,
      executeRoles: ["app_worker"],
    },
    {
      schema: "app",
      name: "prune_system_access_log",
      argTypes: ["integer"],
      owner: "retention_owner",
      securityDefiner: true,
      searchPath: DEFINER_SEARCH_PATH,
      executeRoles: ["app_worker"],
    },
    {
      schema: "app",
      name: "prune_outbox_messages",
      argTypes: ["integer"],
      owner: "retention_owner",
      securityDefiner: true,
      searchPath: DEFINER_SEARCH_PATH,
      executeRoles: ["app_worker"],
    },
    {
      schema: "app",
      name: "prune_command_receipts",
      argTypes: ["integer"],
      owner: "retention_owner",
      securityDefiner: true,
      searchPath: DEFINER_SEARCH_PATH,
      executeRoles: ["app_worker"],
    },
    {
      schema: "app",
      name: "search_ledger_transaction_ids",
      argTypes: ["text", "integer"],
      owner: "search_owner",
      securityDefiner: true,
      searchPath: DEFINER_SEARCH_PATH,
      executeRoles: ["app_web", "app_worker"],
    },
  ])
  .views([
    {
      schema: "public",
      name: "proposal_credit_summary",
      owner: "migrator",
      securityInvoker: true,
      selectRoles: ["app_web", "app_worker"],
    },
  ])
  .policies(antiTodoPolicies);
