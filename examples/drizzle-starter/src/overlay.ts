/**
 * Compact SemanticOverlay and Graph-free queue descriptor for the billing starter.
 * Declares only facts PostgreSQL cannot infer from SQL DDL alone.
 */

import { readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { codecs, nullableField, queueFromOverlay } from "@pgcanon/tx";
import {
  defineOverlay,
  emitKernelBootstrapSql,
  type KernelBootstrapPasswords,
  type ReferenceMigrationStep,
} from "@pgcanon/verify";

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const SCHEMA_SQL_PATH = resolve(THIS_DIR, "../sql/0001_billing_schema.sql");

export const billingOverlay = defineOverlay({
  defaultSchema: "public",
  tables: {
    tenants: {
      scope: { kind: "tenant", tenantKey: "id" },
      lifecycle: { kind: "mutable" },
    },
    tenant_members: {
      scope: { kind: "tenant" },
      lifecycle: { kind: "mutable" },
    },
    wallets: {
      scope: { kind: "tenant" },
      lifecycle: { kind: "mutable" },
    },
    wallet_events: {
      scope: { kind: "tenant" },
      lifecycle: { kind: "appendOnly" },
    },
    webhook_outbox: {
      scope: { kind: "sink", tenantKey: "tenant_id" },
      lifecycle: {
        kind: "queue",
        claimable: true,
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
    "public.system_access_log": {
      scope: { kind: "tenant" },
      lifecycle: {
        kind: "appendOnlyWithRetention",
        minAgeDays: 365,
        actor: "retention_owner",
        ageColumn: "entered_at",
        pruneFunction: "app.prune_system_access_log",
      },
    },
    "public.command_receipts": {
      scope: { kind: "tenant" },
      lifecycle: {
        kind: "appendOnlyWithRetention",
        minAgeDays: 30,
        actor: "retention_owner",
        ageColumn: "created_at",
        pruneFunction: "app.prune_command_receipts",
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
  ignoreTables: ["app._scope_secret", "app._system_audit_secret"],
});

export const webhookOutboxQueue = queueFromOverlay(billingOverlay, "webhook_outbox", {
  primaryKey: ["tenant_id", "id"],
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

/**
 * Returns the ordered migration steps reused by both database provisioning and
 * `verifyAgainstReference` (bootstrap roles/helpers -> domain SQL -> system tables
 * with real FKs referencing `public.tenants`).
 */
export async function loadStarterMigrations(options?: {
  readonly passwords?: KernelBootstrapPasswords;
}): Promise<readonly ReferenceMigrationStep[]> {
  const billingSchemaSql = await readFile(SCHEMA_SQL_PATH, "utf8");
  return [
    {
      name: "0000_kernel_bootstrap.sql",
      sql: emitKernelBootstrapSql({
        includeSystemTables: false,
        ...(options?.passwords !== undefined ? { passwords: options.passwords } : {}),
      }),
      runAs: "admin",
    },
    {
      name: "0001_billing_schema.sql",
      sql: billingSchemaSql,
      runAs: "admin",
    },
    {
      name: "0002_kernel_system_tables.sql",
      sql: emitKernelBootstrapSql({
        tenantsTable: "public.tenants",
        includeSystemTables: true,
        createRoles: false,
        pinRoleSettings: false,
      }),
      runAs: "admin",
    },
  ];
}
