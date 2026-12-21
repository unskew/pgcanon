/**
 * Core invariant: Second-domain live PostgreSQL 18.7 proof with zero Anti-Todo
 * SQL or table names. Boots a fresh template database exclusively from
 * `emitKernelBootstrapSql()` plus a compact 5-table multiplayer world migration,
 * proving `verifyKernelRuntimeContract`, exact `verifySchema`, `asGuest` /
 * `asActor` with `web_scope_proven()`, `companionOf` secret isolation,
 * composite-PK `batched` `unnest` vs `lateral` parity, `definerOnly` +
 * `definerTransition`, `lockPeers` + `lockOrder` DAG, `states.freezePayload`,
 * coalescing queue `dirty_rev` CAS + expired-lease reclaim, and
 * `app.rotate_scope_secrets()`.
 */

import { emitKernelBootstrapSql, verifyKernelRuntimeContract } from "@pgcanon/verify";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";
import {
  apply,
  asActor,
  asGuest,
  asSystem,
  claimQueueBatch,
  codecs,
  col,
  completeCoalescingItem,
  completeQueueItem,
  createPgDriver,
  defineGraph,
  defineProjection,
  definerTransition,
  defineTable,
  emitCatalogGuards,
  isPgCanonInvariantError,
  isPgDatabaseError,
  lockedTransition,
  outputShape,
  type PgDriver,
  run,
  verifySchema,
  worldReadPolicies,
} from "../src/index.js";
import {
  type ClonedDatabaseHandle,
  cloneTemplateDatabase,
  prepareTemplateDatabase,
  type TemplateDatabaseHandle,
} from "../src/testing/index.js";

declare module "vitest" {
  export interface ProvidedContext {
    pgTestConfig: {
      readonly adminUrl: string;
      readonly templateName: string;
      readonly serverVersion: string;
      readonly serverVersionNum: number;
    };
  }
}

const DEFINER_SP = ["pg_catalog", "app", "pg_temp"] as const;
const ACTOR_ALICE = "01940000-0000-7000-8000-000000000001";
const ACTOR_BOB = "01940000-0000-7000-8000-000000000002";

const worldTables = {
  world_actors: defineTable("world_actors", {
    scope: { kind: "world", readPolicy: "public" },
    lifecycle: { kind: "mutable" },
    columns: {
      id: col.uuid().default(),
      handle: col.text(),
      created_at: col.timestamptz().default(),
    },
    primaryKey: ["id"],
    grants: {
      app_web: { select: true },
      app_worker: { select: true },
    },
    uniques: [{ name: "world_actors_handle_unique", columns: ["handle"] }],
  }),

  world_actor_secrets: defineTable("world_actor_secrets", {
    scope: { kind: "world", readPolicy: "custom" },
    lifecycle: { kind: "mutable" },
    companionOf: { table: "world_actors" },
    columns: {
      id: col.uuid(),
      coin_balance: col.bigint().default(),
      cooldown_until: col.timestamptz().nullable(),
    },
    primaryKey: ["id"],
    grants: {
      app_web: { select: true },
    },
    foreignKeys: [
      {
        name: "world_actor_secrets_actor_fk",
        columns: ["id"],
        referencesTable: "world_actors",
        referencesColumns: ["id"],
        onDelete: "RESTRICT",
      },
    ],
  }),

  world_regions: defineTable("world_regions", {
    scope: { kind: "world", readPolicy: "public" },
    lifecycle: { kind: "mutable" },
    definerOnly: true,
    columns: {
      rx: col.integer(),
      ry: col.integer(),
      biome: col.text(),
      updated_at: col.timestamptz().default(),
    },
    primaryKey: ["rx", "ry"],
    grants: {
      app_web: { select: true },
      app_worker: { select: true },
      invariant_owner: { select: true, insert: true, update: ["biome", "updated_at"] },
    },
  }),

  world_claims: defineTable("world_claims", {
    scope: { kind: "world", readPolicy: "public" },
    lifecycle: { kind: "mutable" },
    columns: {
      rx: col.integer(),
      ry: col.integer(),
      actor_id: col.uuid(),
      label: col.text(),
      status: col.enum("open", "frozen").default(),
    },
    primaryKey: ["rx", "ry", "actor_id"],
    grants: {
      app_web: { select: true, insert: true, update: ["label", "status"] },
    },
    foreignKeys: [
      {
        name: "world_claims_region_fk",
        columns: ["rx", "ry"],
        referencesTable: "world_regions",
        referencesColumns: ["rx", "ry"],
        onDelete: "RESTRICT",
      },
      {
        name: "world_claims_actor_fk",
        columns: ["actor_id"],
        referencesTable: "world_actors",
        referencesColumns: ["id"],
        onDelete: "RESTRICT",
      },
    ],
    checks: [{ name: "world_claims_status_check" }],
  }),

  region_dirty_outbox: defineTable("region_dirty_outbox", {
    scope: { kind: "world", readPolicy: "custom" },
    lifecycle: {
      kind: "queue",
      claimable: true,
      mode: "coalescing",
      revColumn: "dirty_rev",
      retentionDays: 30,
      ageColumn: "created_at",
      mutableDeliveryColumns: ["status", "attempts", "lease_epoch", "available_at", "updated_at"],
      pruneFunction: "app.prune_region_dirty_outbox",
    },
    columns: {
      rx: col.integer(),
      ry: col.integer(),
      dirty_rev: col.bigint().default(),
      lease_epoch: col.bigint().default(),
      status: col.enum("pending", "processing", "done").default(),
      attempts: col.integer().default(),
      available_at: col.timestamptz().default(),
      updated_at: col.timestamptz().default(),
      created_at: col.timestamptz().default(),
    },
    primaryKey: ["rx", "ry"],
    grants: {
      app_worker: {
        select: true,
        update: ["status", "attempts", "lease_epoch", "available_at", "updated_at"],
      },
      retention_owner: { select: true, delete: true },
    },
    foreignKeys: [
      {
        name: "region_dirty_outbox_region_fk",
        columns: ["rx", "ry"],
        referencesTable: "world_regions",
        referencesColumns: ["rx", "ry"],
        onDelete: "RESTRICT",
      },
    ],
    checks: [{ name: "region_dirty_outbox_status_check" }],
  }),

  // Kernel-provisioned tables created by emitKernelBootstrapSql().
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

  command_receipts: defineTable("command_receipts", {
    scope: { kind: "tenant" },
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
      scope_kind: col.enum("tenant", "system"),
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
    uniques: [
      {
        name: "command_receipts_idempotency_unique",
        columns: ["tenant_id", "scope_kind", "principal_key", "transition_name", "idempotency_key"],
        nullsNotDistinct: true,
      },
    ],
    grants: {
      app_web: { select: true, insert: true },
      app_worker: { select: true, insert: true },
      retention_owner: { select: true, delete: true },
      purge_owner: { select: true, delete: true },
    },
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
};

const worldGraph = defineGraph(worldTables)
  .relations({
    world_actors: {
      secret: {
        kind: "one",
        fromTable: "world_actors",
        fromColumns: ["id"],
        toTable: "world_actor_secrets",
        toColumns: ["id"],
        innerJoinSafe: false,
      },
    },
    world_regions: {
      claims: {
        kind: "many",
        fromTable: "world_regions",
        fromColumns: ["rx", "ry"],
        toTable: "world_claims",
        toColumns: ["rx", "ry"],
      },
    },
  })
  .invariants([
    {
      kind: "states",
      table: "world_claims",
      column: "status",
      initial: ["open"],
      transitions: { open: ["frozen"], frozen: [] },
      freezeAfter: ["frozen"],
      freezePayload: true,
      constraintName: "world_claims_state_machine",
      triggerName: "world_claims_state_machine",
    },
  ])
  .lockOrder(["world_regions", "world_claims"])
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
      name: "web_scope_proven",
      argTypes: [],
      owner: "invariant_owner",
      securityDefiner: true,
      searchPath: DEFINER_SP,
      executeRoles: ["app_web", "search_owner"],
    },
    {
      schema: "app",
      name: "enter_guest",
      argTypes: [],
      owner: "invariant_owner",
      securityDefiner: true,
      searchPath: DEFINER_SP,
      executeRoles: ["app_web"],
    },
    {
      schema: "app",
      name: "enter_actor",
      argTypes: ["uuid"],
      owner: "invariant_owner",
      securityDefiner: true,
      searchPath: DEFINER_SP,
      executeRoles: ["app_web"],
    },
    {
      schema: "app",
      name: "system_entry_proven",
      argTypes: [],
      owner: "audit_writer",
      securityDefiner: true,
      searchPath: DEFINER_SP,
      executeRoles: ["app_worker", "audit_writer"],
    },
    {
      schema: "app",
      name: "issue_system_audit",
      argTypes: ["uuid", "text", "text"],
      owner: "audit_writer",
      securityDefiner: true,
      searchPath: DEFINER_SP,
      executeRoles: ["app_worker"],
    },
    {
      schema: "app",
      name: "attach_system_audit",
      argTypes: ["uuid", "text", "uuid", "text"],
      owner: "audit_writer",
      securityDefiner: true,
      searchPath: DEFINER_SP,
      executeRoles: ["app_worker"],
    },
    {
      schema: "app",
      name: "prune_system_access_log",
      argTypes: ["integer"],
      owner: "retention_owner",
      securityDefiner: true,
      searchPath: DEFINER_SP,
      executeRoles: ["app_worker"],
    },
    {
      schema: "app",
      name: "prune_command_receipts",
      argTypes: ["integer"],
      owner: "retention_owner",
      securityDefiner: true,
      searchPath: DEFINER_SP,
      executeRoles: ["app_worker"],
    },
    {
      schema: "app",
      name: "paint_world_region",
      argTypes: ["integer", "integer", "text"],
      owner: "invariant_owner",
      securityDefiner: true,
      searchPath: DEFINER_SP,
      executeRoles: ["app_web"],
    },
    {
      schema: "app",
      name: "prune_region_dirty_outbox",
      argTypes: ["integer"],
      owner: "retention_owner",
      securityDefiner: true,
      searchPath: DEFINER_SP,
      executeRoles: ["app_worker"],
    },
  ])
  .policies([
    {
      table: "world_actors",
      name: "world_actors_web_scope_ceiling",
      permissive: false,
      command: "SELECT",
      roles: ["app_web"],
      using:
        "(SELECT app.web_scope_proven()) AND (SELECT app.scope_kind()) IN ('guest', 'actor', 'user', 'tenant')",
    },
    {
      table: "world_actors",
      name: "world_actors_web_read",
      permissive: true,
      command: "SELECT",
      roles: ["app_web"],
      using: "true",
    },
    {
      table: "world_actors",
      name: "world_actors_worker_read",
      permissive: true,
      command: "SELECT",
      roles: ["app_worker"],
      using: "(SELECT app.scope_kind()) IN ('worker', 'system')",
    },
    {
      table: "world_actor_secrets",
      name: "world_actor_secrets_web_ceiling",
      permissive: false,
      command: "ALL",
      roles: ["app_web"],
      using:
        "(SELECT app.web_scope_proven()) AND (SELECT app.scope_kind()) = 'actor' AND id = (SELECT app.current_actor_id())",
      withCheck: "false",
    },
    {
      table: "world_actor_secrets",
      name: "world_actor_secrets_web_self",
      permissive: true,
      command: "SELECT",
      roles: ["app_web"],
      using: "(SELECT app.scope_kind()) = 'actor' AND id = (SELECT app.current_actor_id())",
    },
    {
      table: "world_regions",
      name: "world_regions_web_ceiling",
      permissive: false,
      command: "SELECT",
      roles: ["app_web"],
      using:
        "(SELECT app.web_scope_proven()) AND (SELECT app.scope_kind()) IN ('guest', 'actor', 'user', 'tenant')",
    },
    {
      table: "world_regions",
      name: "world_regions_web_read",
      permissive: true,
      command: "SELECT",
      roles: ["app_web"],
      using: "true",
    },
    {
      table: "world_regions",
      name: "world_regions_worker_read",
      permissive: true,
      command: "SELECT",
      roles: ["app_worker"],
      using: "(SELECT app.scope_kind()) IN ('worker', 'system')",
    },
    {
      table: "world_regions",
      name: "world_regions_inv_all",
      permissive: true,
      command: "ALL",
      roles: ["invariant_owner"],
      using: "true",
      withCheck: "true",
    },
    ...worldReadPolicies("world_claims", { roles: ["app_web"] }),
    {
      table: "world_claims",
      name: "world_claims_web_write_ceiling",
      permissive: false,
      command: "ALL",
      roles: ["app_web"],
      using:
        "(SELECT app.web_scope_proven()) AND (SELECT app.scope_kind()) IN ('guest', 'actor', 'user', 'tenant')",
      withCheck:
        "(SELECT app.web_scope_proven()) AND (SELECT app.scope_kind()) = 'actor' AND actor_id = (SELECT app.current_actor_id())",
    },
    {
      table: "world_claims",
      name: "world_claims_web_insert",
      permissive: true,
      command: "INSERT",
      roles: ["app_web"],
      withCheck:
        "(SELECT app.scope_kind()) = 'actor' AND actor_id = (SELECT app.current_actor_id())",
    },
    {
      table: "world_claims",
      name: "world_claims_web_update",
      permissive: true,
      command: "UPDATE",
      roles: ["app_web"],
      using: "(SELECT app.scope_kind()) = 'actor' AND actor_id = (SELECT app.current_actor_id())",
      withCheck:
        "(SELECT app.scope_kind()) = 'actor' AND actor_id = (SELECT app.current_actor_id())",
    },
    {
      table: "region_dirty_outbox",
      name: "region_dirty_outbox_worker_ceiling",
      permissive: false,
      command: "ALL",
      roles: ["app_worker"],
      using: "(SELECT app.scope_kind()) = 'worker'",
      withCheck: "(SELECT app.scope_kind()) = 'worker'",
    },
    {
      table: "region_dirty_outbox",
      name: "region_dirty_outbox_worker_select",
      permissive: true,
      command: "SELECT",
      roles: ["app_worker"],
      using: "(SELECT app.scope_kind()) = 'worker'",
    },
    {
      table: "region_dirty_outbox",
      name: "region_dirty_outbox_worker_update",
      permissive: true,
      command: "UPDATE",
      roles: ["app_worker"],
      using: "(SELECT app.scope_kind()) = 'worker'",
      withCheck: "(SELECT app.scope_kind()) = 'worker'",
    },
    {
      table: "region_dirty_outbox",
      name: "region_dirty_outbox_retention_delete",
      permissive: true,
      command: "DELETE",
      roles: ["retention_owner"],
      using: "created_at < pg_catalog.now() - interval '30 days' AND status = 'done'",
    },
    {
      table: "region_dirty_outbox",
      name: "region_dirty_outbox_retention_select",
      permissive: true,
      command: "SELECT",
      roles: ["retention_owner"],
      using: "created_at < pg_catalog.now() - interval '30 days' AND status = 'done'",
    },
    // Policies for kernel-provisioned system tables (must match emitKernelBootstrapSql verbatim).
    {
      table: "system_access_log",
      name: "system_access_log_worker_select",
      permissive: true,
      command: "SELECT",
      roles: ["app_worker"],
      using:
        "(SELECT app.scope_kind()) = 'system' AND tenant_id = (SELECT app.current_tenant_id()) AND (SELECT app.system_entry_proven())",
    },
    {
      table: "system_access_log",
      name: "system_access_log_audit_select",
      permissive: true,
      command: "SELECT",
      roles: ["audit_writer"],
      using: "true",
    },
    {
      table: "system_access_log",
      name: "system_access_log_audit_insert",
      permissive: true,
      command: "INSERT",
      roles: ["audit_writer"],
      withCheck: "true",
    },
    {
      table: "system_access_log",
      name: "system_access_log_retention_select",
      permissive: true,
      command: "SELECT",
      roles: ["retention_owner"],
      using: "entered_at < pg_catalog.now() - interval '365 days'",
    },
    {
      table: "system_access_log",
      name: "system_access_log_retention_delete",
      permissive: true,
      command: "DELETE",
      roles: ["retention_owner"],
      using: "entered_at < pg_catalog.now() - interval '365 days'",
    },
    {
      table: "system_access_log",
      name: "system_access_log_purge_select",
      permissive: true,
      command: "SELECT",
      roles: ["purge_owner"],
      using: "tenant_id = (SELECT app.current_tenant_id())",
    },
    {
      table: "system_access_log",
      name: "system_access_log_purge_delete",
      permissive: true,
      command: "DELETE",
      roles: ["purge_owner"],
      using: "tenant_id = (SELECT app.current_tenant_id())",
    },
    {
      table: "system_access_log",
      name: "system_access_log_web_scope_ceiling",
      permissive: false,
      command: "ALL",
      roles: ["app_web"],
      using: "false",
      withCheck: "false",
    },
    {
      table: "system_access_log",
      name: "system_access_log_worker_scope_ceiling",
      permissive: false,
      command: "ALL",
      roles: ["app_worker"],
      using:
        "CASE (SELECT app.scope_kind()) WHEN 'system' THEN tenant_id = (SELECT app.current_tenant_id()) AND (SELECT app.system_entry_proven()) ELSE false END",
      withCheck: "false",
    },
    {
      table: "command_receipts",
      name: "command_receipts_web_tenant_select",
      permissive: true,
      command: "SELECT",
      roles: ["app_web"],
      using:
        "(SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id()) AND scope_kind = 'tenant' AND (principal_key IS NULL OR principal_key = 'user:' || (SELECT app.current_user_id())::text)",
    },
    {
      table: "command_receipts",
      name: "command_receipts_web_tenant_insert",
      permissive: true,
      command: "INSERT",
      roles: ["app_web"],
      withCheck:
        "(SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id()) AND scope_kind = 'tenant' AND (principal_key IS NULL OR principal_key = 'user:' || (SELECT app.current_user_id())::text)",
    },
    {
      table: "command_receipts",
      name: "command_receipts_worker_system_select",
      permissive: true,
      command: "SELECT",
      roles: ["app_worker"],
      using:
        "(SELECT app.scope_kind()) = 'system' AND tenant_id = (SELECT app.current_tenant_id()) AND (SELECT app.system_entry_proven()) AND scope_kind = 'system' AND (principal_key IS NULL OR principal_key = 'actor:' || (SELECT app.system_actor()))",
    },
    {
      table: "command_receipts",
      name: "command_receipts_worker_system_insert",
      permissive: true,
      command: "INSERT",
      roles: ["app_worker"],
      withCheck:
        "(SELECT app.scope_kind()) = 'system' AND tenant_id = (SELECT app.current_tenant_id()) AND (SELECT app.system_entry_proven()) AND scope_kind = 'system' AND (principal_key IS NULL OR principal_key = 'actor:' || (SELECT app.system_actor()))",
    },
    {
      table: "command_receipts",
      name: "command_receipts_retention_select",
      permissive: true,
      command: "SELECT",
      roles: ["retention_owner"],
      using: "created_at < pg_catalog.now() - interval '30 days'",
    },
    {
      table: "command_receipts",
      name: "command_receipts_retention_delete",
      permissive: true,
      command: "DELETE",
      roles: ["retention_owner"],
      using: "created_at < pg_catalog.now() - interval '30 days'",
    },
    {
      table: "command_receipts",
      name: "command_receipts_purge_select",
      permissive: true,
      command: "SELECT",
      roles: ["purge_owner"],
      using: "tenant_id = (SELECT app.current_tenant_id())",
    },
    {
      table: "command_receipts",
      name: "command_receipts_purge_delete",
      permissive: true,
      command: "DELETE",
      roles: ["purge_owner"],
      using: "tenant_id = (SELECT app.current_tenant_id())",
    },
    {
      table: "command_receipts",
      name: "command_receipts_web_scope_ceiling",
      permissive: false,
      command: "ALL",
      roles: ["app_web"],
      using:
        "(SELECT app.web_scope_proven()) AND (SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id()) AND scope_kind = 'tenant' AND (principal_key IS NULL OR principal_key = 'user:' || (SELECT app.current_user_id())::text)",
      withCheck:
        "(SELECT app.web_scope_proven()) AND (SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id()) AND scope_kind = 'tenant' AND (principal_key IS NULL OR principal_key = 'user:' || (SELECT app.current_user_id())::text)",
    },
    {
      table: "command_receipts",
      name: "command_receipts_worker_scope_ceiling",
      permissive: false,
      command: "ALL",
      roles: ["app_worker"],
      using:
        "(SELECT app.scope_kind()) = 'system' AND tenant_id = (SELECT app.current_tenant_id()) AND (SELECT app.system_entry_proven()) AND scope_kind = 'system' AND (principal_key IS NULL OR principal_key = 'actor:' || (SELECT app.system_actor()))",
      withCheck:
        "(SELECT app.scope_kind()) = 'system' AND tenant_id = (SELECT app.current_tenant_id()) AND (SELECT app.system_entry_proven()) AND scope_kind = 'system' AND (principal_key IS NULL OR principal_key = 'actor:' || (SELECT app.system_actor()))",
    },
  ]);

const WORLD_MIGRATION_SQL = [
  "SET ROLE migrator;",
  "",
  "CREATE TABLE public.world_actors (",
  "  id uuid PRIMARY KEY DEFAULT pg_catalog.uuidv7(),",
  "  handle text NOT NULL,",
  "  created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),",
  "  CONSTRAINT world_actors_handle_unique UNIQUE (handle)",
  ");",
  "",
  "CREATE TABLE public.world_actor_secrets (",
  "  id uuid PRIMARY KEY",
  "    CONSTRAINT world_actor_secrets_actor_fk REFERENCES public.world_actors (id) ON DELETE RESTRICT,",
  "  coin_balance bigint NOT NULL DEFAULT 0,",
  "  cooldown_until timestamptz",
  ");",
  "",
  "CREATE TABLE public.world_regions (",
  "  rx integer NOT NULL,",
  "  ry integer NOT NULL,",
  "  biome text NOT NULL,",
  "  updated_at timestamptz NOT NULL DEFAULT pg_catalog.now(),",
  "  PRIMARY KEY (rx, ry)",
  ");",
  "",
  "CREATE TABLE public.world_claims (",
  "  rx integer NOT NULL,",
  "  ry integer NOT NULL,",
  "  actor_id uuid NOT NULL",
  "    CONSTRAINT world_claims_actor_fk REFERENCES public.world_actors (id) ON DELETE RESTRICT,",
  "  label text NOT NULL,",
  "  status text NOT NULL DEFAULT 'open'",
  "    CONSTRAINT world_claims_status_check CHECK (status IN ('open', 'frozen')),",
  "  PRIMARY KEY (rx, ry, actor_id),",
  "  CONSTRAINT world_claims_region_fk FOREIGN KEY (rx, ry)",
  "    REFERENCES public.world_regions (rx, ry) ON DELETE RESTRICT",
  ");",
  "",
  "CREATE TABLE public.region_dirty_outbox (",
  "  rx integer NOT NULL,",
  "  ry integer NOT NULL,",
  "  dirty_rev bigint NOT NULL DEFAULT 1,",
  "  lease_epoch bigint NOT NULL DEFAULT 0,",
  "  status text NOT NULL DEFAULT 'pending'",
  "    CONSTRAINT region_dirty_outbox_status_check CHECK (status IN ('pending', 'processing', 'done')),",
  "  attempts integer NOT NULL DEFAULT 0,",
  "  available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),",
  "  updated_at timestamptz NOT NULL DEFAULT pg_catalog.now(),",
  "  created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),",
  "  PRIMARY KEY (rx, ry),",
  "  CONSTRAINT region_dirty_outbox_region_fk FOREIGN KEY (rx, ry)",
  "    REFERENCES public.world_regions (rx, ry) ON DELETE RESTRICT",
  ");",
  "",
  "CREATE OR REPLACE FUNCTION app.paint_world_region(p_rx integer, p_ry integer, p_biome text)",
  "RETURNS TABLE (rx integer, ry integer, biome text)",
  "LANGUAGE plpgsql SECURITY DEFINER",
  "SET search_path = pg_catalog, app, pg_temp",
  "AS $$",
  "#variable_conflict use_column",
  "BEGIN",
  "  IF NOT app.web_scope_proven() OR app.scope_kind() IS DISTINCT FROM 'actor' THEN",
  "    RAISE EXCEPTION 'paint_world_region requires proven actor scope' USING ERRCODE = '42501';",
  "  END IF;",
  "  INSERT INTO public.world_regions (rx, ry, biome, updated_at)",
  "  VALUES (p_rx, p_ry, p_biome, pg_catalog.now())",
  "  ON CONFLICT (rx, ry) DO UPDATE",
  "    SET biome = EXCLUDED.biome, updated_at = pg_catalog.now();",
  "  RETURN QUERY SELECT r.rx, r.ry, r.biome FROM public.world_regions r WHERE r.rx = p_rx AND r.ry = p_ry;",
  "END;",
  "$$;",
  "",
  "CREATE OR REPLACE FUNCTION app.prune_region_dirty_outbox(p_batch_limit integer DEFAULT 1000)",
  "RETURNS integer LANGUAGE plpgsql SECURITY DEFINER",
  "SET search_path = pg_catalog, app, pg_temp",
  "AS $$",
  "DECLARE v_deleted integer;",
  "BEGIN",
  "  WITH doomed AS (",
  "    SELECT rx, ry FROM public.region_dirty_outbox",
  "     WHERE created_at < pg_catalog.now() - interval '30 days' AND status = 'done'",
  "     LIMIT p_batch_limit",
  "  )",
  "  DELETE FROM public.region_dirty_outbox o USING doomed WHERE o.rx = doomed.rx AND o.ry = doomed.ry;",
  "  GET DIAGNOSTICS v_deleted = ROW_COUNT;",
  "  RETURN v_deleted;",
  "END;",
  "$$;",
  "",
  "RESET ROLE;",
  "ALTER FUNCTION app.paint_world_region(integer, integer, text) OWNER TO invariant_owner;",
  "ALTER FUNCTION app.prune_region_dirty_outbox(integer) OWNER TO retention_owner;",
  "REVOKE ALL ON FUNCTION app.paint_world_region(integer, integer, text) FROM PUBLIC;",
  "REVOKE ALL ON FUNCTION app.prune_region_dirty_outbox(integer) FROM PUBLIC;",
].join("\n");

const worldGuards = emitCatalogGuards(worldGraph);
const WORLD_GUARDS_SQL = worldGuards.batches
  .filter(
    (b) =>
      b.scope !== "table:public.system_access_log" && b.scope !== "table:public.command_receipts",
  )
  .map((b) => b.sql)
  .join("\n\n");

// Projections & Transitions over worldGraph
const actorsProjection = defineProjection(worldGraph, {
  name: "world.list_actors",
  from: "world_actors",
  alias: "a",
  cardinality: "many",
  limit: 50,
  scopes: ["guest", "actor"],
  joins: {
    secret: { relation: "secret", table: worldTables.world_actor_secrets, alias: "ws" },
  },
  orderBy: ({ cols, expr }) => [expr.asc(cols.handle)],
  select: ({ cols, group, joined }) => ({
    id: cols.id,
    handle: cols.handle,
    secret: group(joined.secret.id, {
      coinBalance: joined.secret.coin_balance,
      cooldownUntil: joined.secret.cooldown_until,
    }),
  }),
});

const regionsWithClaimsProjection = defineProjection(worldGraph, {
  name: "world.regions_with_claims",
  from: "world_regions",
  alias: "r",
  cardinality: "many",
  limit: 50,
  strategy: "lateral",
  scopes: ["guest", "actor"],
  orderBy: ({ cols, expr }) => [expr.asc(cols.rx), expr.asc(cols.ry)],
  select: ({ cols, many, expr }) => ({
    rx: cols.rx,
    ry: cols.ry,
    biome: cols.biome,
    claims: many("claims", {
      table: worldTables.world_claims,
      alias: "wc",
      orderBy: ({ cols: cc }) => [expr.asc(cc.actor_id)],
      select: ({ cols: cc }) => ({
        actorId: cc.actor_id,
        label: cc.label,
        status: cc.status,
      }),
    }),
  }),
});

const paintRegionTransition = definerTransition(worldGraph, {
  name: "world.paint_region",
  scopes: ["actor"],
  touchesTables: ["world_regions"],
  functionName: "app.paint_world_region",
  argTypes: ["integer", "integer", "text"],
  args: ({
    input,
  }: {
    readonly input: { readonly rx: number; readonly ry: number; readonly biome: string };
  }) => [input.rx, input.ry, input.biome],
  selectColumns: [
    { sqlExpr: "rx::text", alias: "rx" },
    { sqlExpr: "ry::text", alias: "ry" },
    { sqlExpr: "biome", alias: "biome" },
  ],
  output: outputShape({
    rx: codecs.integer,
    ry: codecs.integer,
    biome: codecs.text,
  }),
});

const freezeClaimTransition = lockedTransition<
  {
    readonly peers: readonly { readonly rx: number; readonly ry: number }[];
    readonly targetRx: number;
    readonly targetRy: number;
    readonly actorId: string;
    readonly nextLabel?: string;
  },
  readonly Record<string, unknown>[],
  {
    readonly rx: typeof codecs.integer;
    readonly ry: typeof codecs.integer;
    readonly status: typeof codecs.text;
  },
  never,
  "StateMachineViolation"
>(worldGraph, {
  name: "world.freeze_claim",
  scopes: ["actor"],
  touchesTables: ["world_regions", "world_claims"],
  onConstraint: {
    world_claims_state_machine: "StateMachineViolation",
  },
  output: outputShape({
    rx: codecs.integer,
    ry: codecs.integer,
    status: codecs.text,
  }),
  locks: ({ input }) => [
    {
      kind: "lockPeers",
      table: "world_claims",
      keys: input.peers.map((p) => ({ rx: p.rx, ry: p.ry, actor_id: input.actorId })),
      strength: "FOR NO KEY UPDATE",
      selectColumns: ["rx", "ry", "actor_id", "status", "label"],
    },
  ],
  loadState: async () => [],
  decide: ({ input }) => ({
    kind: "apply",
    effects: [
      {
        kind: "update",
        table: "world_claims",
        where: { rx: input.targetRx, ry: input.targetRy, actor_id: input.actorId },
        set: {
          status: "frozen",
          ...(input.nextLabel !== undefined ? { label: input.nextLabel } : {}),
        },
        returning: ["rx", "ry", "status"],
      },
    ],
    buildValue: () => ({
      rx: input.targetRx,
      ry: input.targetRy,
      status: "frozen",
    }),
  }),
});

const invertedLockOrderTransition = lockedTransition<
  Record<string, never>,
  Record<string, never>,
  { readonly ok: typeof codecs.boolean }
>(worldGraph, {
  name: "world.inverted_lock_order",
  scopes: ["actor"],
  touchesTables: ["world_regions", "world_claims"],
  output: outputShape({ ok: codecs.boolean }),
  locks: () => [
    {
      kind: "lockPeers",
      table: "world_claims",
      keys: [{ rx: 0, ry: 1, actor_id: ACTOR_ALICE }],
      strength: "FOR NO KEY UPDATE",
    },
    {
      kind: "lockPeers",
      table: "world_regions",
      keys: [{ rx: 0, ry: 1 }],
      strength: "FOR SHARE",
    },
  ],
  loadState: async () => ({}),
  decide: () => ({
    kind: "apply",
    effects: [],
    buildValue: () => ({ ok: true }),
  }),
});

describe("Second-Domain Live Proof — Multiplayer World (PG 18.7, Zero Anti-Todo SQL)", () => {
  let template: TemplateDatabaseHandle;
  let clone: ClonedDatabaseHandle;
  let admin: PgDriver;
  let web: PgDriver;
  let worker: PgDriver;

  beforeAll(async () => {
    const cfg = inject("pgTestConfig");
    template = await prepareTemplateDatabase({
      adminUrl: cfg.adminUrl,
      templateName: `pgcanon_tpl_world_${process.pid}`,
      migratorPassword: "pgcanon_migrator",
      connectRoles: ["migrator", "app_web", "app_worker"],
      migrations: [
        {
          name: "0001_kernel_bootstrap.sql",
          sql: emitKernelBootstrapSql(),
          runAs: "admin",
        },
        {
          name: "0002_world_schema.sql",
          sql: WORLD_MIGRATION_SQL,
          runAs: "admin",
        },
        {
          name: "0003_world_guards.sql",
          sql: WORLD_GUARDS_SQL,
          runAs: "admin",
        },
      ],
    });

    clone = await cloneTemplateDatabase(
      {
        adminUrl: cfg.adminUrl,
        templateName: template.templateName,
        connectRoles: ["migrator", "app_web", "app_worker"],
      },
      `pgc_world_${process.pid}`,
    );

    admin = createPgDriver({ connectionString: clone.urlFor("postgres"), max: 4 });
    web = createPgDriver({ connectionString: clone.urlFor("app_web", "pgcanon_app_web"), max: 6 });
    worker = createPgDriver({
      connectionString: clone.urlFor("app_worker", "pgcanon_app_worker"),
      max: 6,
    });

    // Seed world actors, private companion secrets, regions (no cross-pair collisions!), claims & dirty outbox.
    await admin.query(
      `INSERT INTO public.world_actors (id, handle) VALUES ($1::uuid, 'alice'), ($2::uuid, 'bob')`,
      [ACTOR_ALICE, ACTOR_BOB],
    );
    await admin.query(
      `INSERT INTO public.world_actor_secrets (id, coin_balance, cooldown_until)
       VALUES ($1::uuid, 4200, '2026-12-20T00:00:00Z'), ($2::uuid, 9900, NULL)`,
      [ACTOR_ALICE, ACTOR_BOB],
    );
    await admin.query(
      `INSERT INTO public.world_regions (rx, ry, biome)
       VALUES (0, 0, 'meadow'), (0, 1, 'forest'), (1, 0, 'desert'), (1, 1, 'tundra')`,
    );
    await admin.query(
      `INSERT INTO public.world_claims (rx, ry, actor_id, label, status)
       VALUES (0, 1, $1::uuid, 'Alice Forest Outpost', 'open'),
              (1, 0, $2::uuid, 'Bob Desert Camp', 'open')`,
      [ACTOR_ALICE, ACTOR_BOB],
    );
    await admin.query(
      `INSERT INTO public.region_dirty_outbox (rx, ry, dirty_rev, status)
       VALUES (0, 0, 1, 'pending'), (1, 0, 1, 'pending')`,
    );
  });

  afterAll(async () => {
    await Promise.allSettled([web?.close(), worker?.close(), admin?.close()]);
    if (clone !== undefined) await clone.drop().catch(() => {});
    if (template !== undefined) await template.drop().catch(() => {});
  });

  it("passes verifyKernelRuntimeContract and exact verifySchema with zero diagnostics", async () => {
    const contract = await verifyKernelRuntimeContract(admin);
    expect(contract.diagnostics).toEqual([]);
    expect(contract.ok).toBe(true);

    const schemaReport = await verifySchema(admin, worldGraph, { mode: "exact" });
    expect(schemaReport.diagnostics).toEqual([]);
    expect(schemaReport.ok).toBe(true);
  });

  it("enforces web_scope_proven(), companionOf LEFT JOIN isolation, and composite-PK unnest parity", async () => {
    // Forged GUC without app.enter_guest() sees zero rows.
    const webConn = await web.connect();
    try {
      await webConn.query("BEGIN READ ONLY");
      await webConn.query("SELECT pg_catalog.set_config('app.scope_kind', 'guest', true)");
      const forged = await webConn.query<{ readonly cnt: string }>(
        "SELECT count(*)::text AS cnt FROM public.world_actors",
      );
      await webConn.query("ROLLBACK");
      expect(forged.rows[0]?.cnt).toBe("0");
    } finally {
      webConn.release();
    }

    // Companion join always uses LEFT JOIN (never INNER JOIN).
    const compiled = actorsProjection.compile(asGuest(), {}, { strategy: "lateral" });
    expect(compiled.strategy).toBe("lateral");
    if (compiled.strategy === "lateral") {
      expect(compiled.query.sql).toContain("LEFT JOIN public.world_actor_secrets");
    }

    // Guest sees public handles with null secrets.
    const guestActors = await run(web, actorsProjection, asGuest(), {});
    expect(guestActors.status).toBe("ok");
    if (guestActors.status === "ok") {
      expect(guestActors.value).toEqual([
        { id: ACTOR_ALICE, handle: "alice", secret: null },
        { id: ACTOR_BOB, handle: "bob", secret: null },
      ]);
    }

    // Alice sees ONLY her own secret row; Bob's secret stays null.
    const aliceActors = await run(web, actorsProjection, asActor(ACTOR_ALICE), {});
    expect(aliceActors.status).toBe("ok");
    if (aliceActors.status === "ok") {
      expect(aliceActors.value).toEqual([
        {
          id: ACTOR_ALICE,
          handle: "alice",
          secret: { coinBalance: 4200n, cooldownUntil: "2026-12-20T00:00:00.000000Z" },
        },
        { id: ACTOR_BOB, handle: "bob", secret: null },
      ]);
    }

    // Composite-PK batched unnest join matches lateral bit-for-bit with zero cross-pair false matches.
    const batchedPlan = regionsWithClaimsProjection.compile(asGuest(), {}, { strategy: "batched" });
    expect(batchedPlan.strategy).toBe("batched");
    if (batchedPlan.strategy === "batched") {
      const child = batchedPlan.branches[0]?.buildChildQuery([
        { __pgcanon_pk_0: "0", __pgcanon_pk_1: "1" },
        { __pgcanon_pk_0: "1", __pgcanon_pk_1: "0" },
      ]);
      expect(child?.sql).toContain("INNER JOIN unnest(");
    }

    const latRes = await run(
      web,
      regionsWithClaimsProjection,
      asGuest(),
      {},
      { strategy: "lateral" },
    );
    const batRes = await run(
      web,
      regionsWithClaimsProjection,
      asGuest(),
      {},
      { strategy: "batched" },
    );
    expect(latRes.status).toBe("ok");
    expect(batRes.status).toBe("ok");
    if (latRes.status === "ok" && batRes.status === "ok") {
      expect(batRes.value).toEqual(latRes.value);
      expect(batRes.value).toHaveLength(4);
      expect(batRes.value[0]?.claims).toEqual([]); // (0,0) must NOT falsely match (0,1)/(1,0)!
      expect(batRes.value[1]?.claims).toHaveLength(1); // (0,1)
      expect(batRes.value[2]?.claims).toHaveLength(1); // (1,0)
      expect(batRes.value[3]?.claims).toEqual([]); // (1,1)
    }
  });

  it("mutates definerOnly world_regions via definerTransition while blocking direct app_web DML (42501)", async () => {
    const webConn = await web.connect();
    try {
      await webConn.query("BEGIN");
      await webConn.query("SELECT app.enter_actor($1::uuid)", [ACTOR_ALICE]);
      await expect(
        webConn.query("INSERT INTO public.world_regions (rx, ry, biome) VALUES (9, 9, 'lava')"),
      ).rejects.toSatisfy((err: unknown) => isPgDatabaseError(err) && err.code === "42501");
      await webConn.query("ROLLBACK");
    } finally {
      webConn.release();
    }

    const res = await apply(web, paintRegionTransition, asActor(ACTOR_ALICE), {
      rx: 2,
      ry: 2,
      biome: "volcano",
    });
    expect(res.status).toBe("applied");
    if (res.status === "applied") {
      expect(res.value).toEqual({ rx: 2, ry: 2, biome: "volcano" });
    }
  });

  it("enforces lockPeers canonical ordering, lockOrder DAG, and states.freezePayload trigger", async () => {
    // lockOrder inversion fails closed before hitting PG.
    await expect(
      apply(web, invertedLockOrderTransition, asActor(ACTOR_ALICE), {}),
    ).rejects.toSatisfy(
      (err: unknown) => isPgCanonInvariantError(err) && err.code === "PGCANON_LOCK_ORDER_INVERSION",
    );

    const traces: string[] = [];
    // Mutating payload column `label` fails with 23514 (world_claims_state_machine).
    const badPayload = await apply(
      web,
      freezeClaimTransition,
      asActor(ACTOR_ALICE),
      {
        peers: [
          { rx: 1, ry: 0 },
          { rx: 0, ry: 1 },
        ],
        targetRx: 0,
        targetRy: 1,
        actorId: ACTOR_ALICE,
        nextLabel: "Tampered",
      },
      { onTrace: (ev) => traces.push(ev.sql) },
    );
    expect(badPayload.status).toBe("rejected");
    if (badPayload.status === "rejected") {
      expect(badPayload.reason).toEqual({
        kind: "ConstraintViolation",
        code: "StateMachineViolation",
        constraint: "world_claims_state_machine",
      });
    }
    expect(
      traces.some(
        (sql) =>
          sql.includes("FROM public.world_claims t") &&
          sql.includes("INNER JOIN unnest(") &&
          sql.includes("ORDER BY t.rx ASC, t.ry ASC, t.actor_id ASC") &&
          sql.includes("FOR NO KEY UPDATE"),
      ),
    ).toBe(true);

    // State-only transition open -> frozen succeeds cleanly.
    const okFreeze = await apply(web, freezeClaimTransition, asActor(ACTOR_ALICE), {
      peers: [
        { rx: 1, ry: 0 },
        { rx: 0, ry: 1 },
      ],
      targetRx: 0,
      targetRy: 1,
      actorId: ACTOR_ALICE,
    });
    expect(okFreeze.status).toBe("applied");

    // Re-updating frozen row is blocked by freezeAfter trigger.
    const afterFreeze = await apply(web, freezeClaimTransition, asActor(ACTOR_ALICE), {
      peers: [{ rx: 0, ry: 1 }],
      targetRx: 0,
      targetRy: 1,
      actorId: ACTOR_ALICE,
    });
    expect(afterFreeze.status).toBe("rejected");
    if (afterFreeze.status === "rejected") {
      expect(afterFreeze.reason).toEqual({
        kind: "ConstraintViolation",
        code: "StateMachineViolation",
        constraint: "world_claims_state_machine",
      });
    }
  });

  it("claims coalescing dirty_rev queues, preserves concurrent re-dirtying, and reclaims expired leases", async () => {
    const claimed = await claimQueueBatch(worker, worldGraph, {
      table: "region_dirty_outbox",
      scope: asSystem("tile-worker"),
      limit: 10,
      leaseSeconds: 60,
    });
    expect(claimed.items).toHaveLength(2);
    expect(claimed.items.map((r) => [r["rx"], r["ry"], r["attempts"]])).toEqual([
      [0, 0, 1],
      [1, 0, 1],
    ]);

    // Worker cannot forge dirty_rev directly (column UPDATE revoked).
    await expect(
      worker.query("UPDATE public.region_dirty_outbox SET dirty_rev = 99 WHERE rx = 0 AND ry = 0"),
    ).rejects.toSatisfy((err: unknown) => isPgDatabaseError(err) && err.code === "42501");

    // Simulate concurrent invalidation of (0, 0) during rendering.
    await admin.query(
      "UPDATE public.region_dirty_outbox SET dirty_rev = dirty_rev + 1 WHERE rx = 0 AND ry = 0",
    );

    // Omitting expectedLeaseEpoch on a coalescing queue with `lease_epoch` fails closed.
    await expect(
      completeCoalescingItem(worker, worldGraph, {
        table: "region_dirty_outbox",
        scope: asSystem("tile-worker"),
        key: { rx: 0, ry: 0 },
        claimedRev: 1n,
      }),
    ).rejects.toSatisfy(
      (err: unknown) => isPgCanonInvariantError(err) && err.code === "PGCANON_MISSING_LEASE_FENCE",
    );

    const requeued = await completeCoalescingItem(worker, worldGraph, {
      table: "region_dirty_outbox",
      scope: asSystem("tile-worker"),
      key: { rx: 0, ry: 0 },
      claimedRev: 1n,
      expectedLeaseEpoch: 1n,
    });
    expect(requeued).toMatchObject({
      found: true,
      statusAfter: "pending",
      revAfter: 2n,
      requeued: true,
    });

    const completed = await completeCoalescingItem(worker, worldGraph, {
      table: "region_dirty_outbox",
      scope: asSystem("tile-worker"),
      key: { rx: 1, ry: 0 },
      claimedRev: 1n,
      expectedLeaseEpoch: 1n,
    });
    expect(completed).toMatchObject({
      found: true,
      statusAfter: "done",
      revAfter: 1n,
      requeued: false,
    });

    // Simulate expired processing lease on (0, 0); rev-mismatch requeue reset attempts to 0 for rev 2,
    // so reclaiming increments attempts to 1 while advancing monotonic lease_epoch to 2.
    await admin.query(
      `UPDATE public.region_dirty_outbox
          SET status = 'processing', available_at = pg_catalog.now() - interval '5 seconds'
        WHERE rx = 0 AND ry = 0`,
    );
    const reclaimed = await claimQueueBatch(worker, worldGraph, {
      table: "region_dirty_outbox",
      scope: asSystem("tile-worker"),
      limit: 10,
      leaseSeconds: 60,
    });
    expect(reclaimed.items).toHaveLength(1);
    expect(reclaimed.items[0]).toMatchObject({
      rx: 0,
      ry: 0,
      attempts: 1,
      lease_epoch: 2n,
      dirty_rev: 2n,
    });

    // Stale expired worker (lease_epoch = 1) cannot clobber active worker's processing lease (lease_epoch = 2)!
    const staleClobber = await completeCoalescingItem(worker, worldGraph, {
      table: "region_dirty_outbox",
      scope: asSystem("stale-worker"),
      key: { rx: 0, ry: 0 },
      claimedRev: 2n,
      expectedLeaseEpoch: 1n,
    });
    expect(staleClobber).toMatchObject({ found: false, requeued: false });

    const stillProcessing = await admin.query<{
      readonly status: string;
      readonly attempts: string;
    }>(
      `SELECT status, attempts::text AS attempts FROM public.region_dirty_outbox WHERE rx = 0 AND ry = 0`,
    );
    expect(stillProcessing.rows[0]).toEqual({ status: "processing", attempts: "1" });

    // Active worker (lease_epoch = 2) completes cleanly, and a subsequent duplicate completion finds 0 rows.
    const activeDone = await completeCoalescingItem(worker, worldGraph, {
      table: "region_dirty_outbox",
      scope: asSystem("tile-worker"),
      key: { rx: 0, ry: 0 },
      claimedRev: 2n,
      expectedLeaseEpoch: 2n,
    });
    expect(activeDone).toMatchObject({
      found: true,
      statusAfter: "done",
      revAfter: 2n,
      requeued: false,
    });

    const duplicateDone = await completeCoalescingItem(worker, worldGraph, {
      table: "region_dirty_outbox",
      scope: asSystem("tile-worker"),
      key: { rx: 0, ry: 0 },
      claimedRev: 2n,
      expectedLeaseEpoch: 2n,
    });
    expect(duplicateDone).toMatchObject({ found: false, requeued: false });
  });

  it("rejects completeQueueItem on coalescing queues and resets attempts on done so re-dirtying never dead-letters under maxAttempts", async () => {
    const workerScope = asSystem("tile-worker");

    await expect(
      completeQueueItem(worker, worldGraph, {
        table: "region_dirty_outbox",
        scope: workerScope,
        key: { rx: 0, ry: 0 },
        outcome: "delivered",
        expectedLeaseEpoch: 1n,
      }),
    ).rejects.toSatisfy(
      (err: unknown) =>
        isPgCanonInvariantError(err) && err.code === "PGCANON_USE_COMPLETE_COALESCING",
    );

    // Completing (0, 0) in the previous test reset attempts back to 0.
    const afterPrevDone = await admin.query<{ readonly attempts: string }>(
      `SELECT attempts::text AS attempts FROM public.region_dirty_outbox WHERE rx = 0 AND ry = 0`,
    );
    expect(afterPrevDone.rows[0]?.attempts).toBe("0");

    // Re-dirty, claim with maxAttempts: 2, and complete 3 separate times.
    for (let cycle = 1; cycle <= 3; cycle += 1) {
      await admin.query(
        `UPDATE public.region_dirty_outbox
            SET status = 'pending',
                dirty_rev = dirty_rev + 1,
                available_at = pg_catalog.now() - interval '5 seconds'
          WHERE rx = 0 AND ry = 0`,
      );
      const claimed = await claimQueueBatch(worker, worldGraph, {
        table: "region_dirty_outbox",
        scope: workerScope,
        limit: 5,
        leaseSeconds: 60,
        maxAttempts: 2,
        unsafeAllowRevisionBlindMaxAttempts: true,
      });
      expect(claimed.items).toHaveLength(1);
      const item = claimed.items[0];
      expect(item?.["attempts"]).toBe(1);
      const claimedRev = item?.["dirty_rev"] as bigint;
      const claimedEpoch = item?.["lease_epoch"] as bigint;

      const done = await completeCoalescingItem(worker, worldGraph, {
        table: "region_dirty_outbox",
        scope: workerScope,
        key: { rx: 0, ry: 0 },
        claimedRev,
        expectedLeaseEpoch: claimedEpoch,
      });
      expect(done).toMatchObject({ found: true, statusAfter: "done", requeued: false });

      const dbRow = await admin.query<{ readonly attempts: string; readonly status: string }>(
        `SELECT status, attempts::text AS attempts FROM public.region_dirty_outbox WHERE rx = 0 AND ry = 0`,
      );
      expect(dbRow.rows[0]).toEqual({ status: "done", attempts: "0" });
    }
  });

  it("rotates scope secrets via app.rotate_scope_secrets() and keeps enter_guest/enter_actor working", async () => {
    await expect(web.query("SELECT app.rotate_scope_secrets()")).rejects.toSatisfy(
      (err: unknown) => isPgDatabaseError(err) && err.code === "42501",
    );
    await expect(web.query("SELECT secret FROM app._scope_secret")).rejects.toSatisfy(
      (err: unknown) => isPgDatabaseError(err) && err.code === "42501",
    );

    const before = await admin.query<{ readonly ws: string; readonly sa: string }>(
      `SELECT (SELECT encode(secret, 'hex') FROM app._scope_secret WHERE id = 1) AS ws,
              (SELECT encode(secret, 'hex') FROM app._system_audit_secret WHERE id = 1) AS sa`,
    );
    await admin.query("SELECT app.rotate_scope_secrets()");
    const after = await admin.query<{ readonly ws: string; readonly sa: string }>(
      `SELECT (SELECT encode(secret, 'hex') FROM app._scope_secret WHERE id = 1) AS ws,
              (SELECT encode(secret, 'hex') FROM app._system_audit_secret WHERE id = 1) AS sa`,
    );
    expect(after.rows[0]?.ws).not.toBe(before.rows[0]?.ws);
    expect(after.rows[0]?.sa).not.toBe(before.rows[0]?.sa);

    const guestAfter = await run(web, actorsProjection, asGuest(), {});
    expect(guestAfter.status).toBe("ok");
    const actorAfter = await run(web, actorsProjection, asActor(ACTOR_BOB), {});
    expect(actorAfter.status).toBe("ok");
    if (actorAfter.status === "ok") {
      expect(actorAfter.value[1]?.secret).toEqual({ coinBalance: 9900n, cooldownUntil: null });
    }
  });
});
