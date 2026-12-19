/**
 * Core invariant: Complete permissive-paths + `AS RESTRICTIVE` scope-ceiling
 * policy matrix for all 16 RLS-protected Anti-Todo tables, authored cleanly
 * via small domain-scoped helpers so `emitCatalogGuards(antiTodoGraph)` reproduces
 * Iterations 0a/0b semantically 1:1.
 */

import type { PolicyDef } from "@pgcanon/kernel";

const TENANT_EQ =
  "(SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id())";
const SYSTEM_EQ =
  "(SELECT app.scope_kind()) = 'system' AND tenant_id = (SELECT app.current_tenant_id()) AND (SELECT app.system_entry_proven())";
/** Unforgeable per-transaction web-scope proof minted by every app_web entry function. */
const WEB_PROVEN = "(SELECT app.web_scope_proven())";
const ROLE_WRITER = "(SELECT app.actor_role()) IN ('owner', 'member')";
const PURGE_EQ = "tenant_id = (SELECT app.current_tenant_id())";

function standardTenantPolicies(
  table: string,
  opts: {
    readonly webInsert?: boolean;
    readonly webUpdate?: boolean;
    readonly webDelete?: boolean;
    readonly workerInsert?: boolean;
    readonly invariantSelect?: boolean;
    readonly invariantLock?: boolean;
  },
): readonly PolicyDef[] {
  const list: PolicyDef[] = [
    {
      name: `${table}_web_tenant_select`,
      table,
      permissive: true,
      command: "SELECT",
      roles: ["app_web"],
      using: TENANT_EQ,
    },
  ];
  if (opts.webInsert) {
    list.push({
      name: `${table}_web_tenant_insert`,
      table,
      permissive: true,
      command: "INSERT",
      roles: ["app_web"],
      withCheck: `${TENANT_EQ} AND ${ROLE_WRITER}`,
    });
  }
  if (opts.webUpdate) {
    list.push({
      name: `${table}_web_tenant_update`,
      table,
      permissive: true,
      command: "UPDATE",
      roles: ["app_web"],
      using: `${TENANT_EQ} AND ${ROLE_WRITER}`,
      withCheck: "tenant_id = (SELECT app.current_tenant_id())",
    });
  }
  if (opts.webDelete) {
    list.push({
      name: `${table}_web_tenant_delete`,
      table,
      permissive: true,
      command: "DELETE",
      roles: ["app_web"],
      using: `${TENANT_EQ} AND ${ROLE_WRITER}`,
    });
  }
  list.push({
    name: `${table}_worker_system_select`,
    table,
    permissive: true,
    command: "SELECT",
    roles: ["app_worker"],
    using: SYSTEM_EQ,
  });
  if (opts.workerInsert) {
    list.push({
      name: `${table}_worker_system_insert`,
      table,
      permissive: true,
      command: "INSERT",
      roles: ["app_worker"],
      withCheck: SYSTEM_EQ,
    });
  }
  if (opts.invariantSelect) {
    list.push({
      name: `${table}_invariant_select`,
      table,
      permissive: true,
      command: "SELECT",
      roles: ["invariant_owner"],
      using: "true",
    });
  }
  if (opts.invariantLock) {
    list.push({
      name: `${table}_invariant_lock`,
      table,
      permissive: true,
      command: "UPDATE",
      roles: ["invariant_owner"],
      using: "true",
      withCheck: "false",
    });
  }
  list.push(
    {
      name: `${table}_purge_select`,
      table,
      permissive: true,
      command: "SELECT",
      roles: ["purge_owner"],
      using: PURGE_EQ,
    },
    {
      name: `${table}_purge_delete`,
      table,
      permissive: true,
      command: "DELETE",
      roles: ["purge_owner"],
      using: PURGE_EQ,
    },
    {
      name: `${table}_web_scope_ceiling`,
      table,
      permissive: false,
      command: "ALL",
      roles: ["app_web"],
      using: `${WEB_PROVEN} AND ${TENANT_EQ}`,
      withCheck: `${WEB_PROVEN} AND ${TENANT_EQ}`,
    },
    {
      name: `${table}_worker_scope_ceiling`,
      table,
      permissive: false,
      command: "ALL",
      roles: ["app_worker"],
      using: SYSTEM_EQ,
      withCheck: opts.workerInsert ? SYSTEM_EQ : "false",
    },
  );
  return list;
}

export const antiTodoPolicies: readonly PolicyDef[] = [
  // ---- users ----
  {
    name: "users_web_self_select",
    table: "users",
    permissive: true,
    command: "SELECT",
    roles: ["app_web"],
    using: "id = (SELECT app.current_user_id())",
  },
  {
    name: "users_web_comember_select",
    table: "users",
    permissive: true,
    command: "SELECT",
    roles: ["app_web"],
    using: "(SELECT app.scope_kind()) = 'tenant' AND app.is_user_in_current_tenant(id)",
  },
  {
    name: "users_worker_system_select",
    table: "users",
    permissive: true,
    command: "SELECT",
    roles: ["app_worker"],
    using:
      "(SELECT app.scope_kind()) = 'system' AND (SELECT app.system_entry_proven()) AND app.is_user_in_current_tenant(id)",
  },
  {
    name: "users_invariant_select",
    table: "users",
    permissive: true,
    command: "SELECT",
    roles: ["invariant_owner"],
    using: "true",
  },
  {
    name: "users_web_scope_ceiling",
    table: "users",
    permissive: false,
    command: "ALL",
    roles: ["app_web"],
    using: `${WEB_PROVEN} AND CASE (SELECT app.scope_kind())
      WHEN 'user' THEN id = (SELECT app.current_user_id())
      WHEN 'invite' THEN id = (SELECT app.current_user_id())
      WHEN 'tenant' THEN id = (SELECT app.current_user_id()) OR app.is_user_in_current_tenant(id)
      ELSE false
    END`,
    withCheck: "false",
  },
  {
    name: "users_worker_scope_ceiling",
    table: "users",
    permissive: false,
    command: "ALL",
    roles: ["app_worker"],
    using: `CASE (SELECT app.scope_kind())
      WHEN 'system' THEN (SELECT app.system_entry_proven()) AND app.is_user_in_current_tenant(id)
      ELSE false
    END`,
    withCheck: "false",
  },

  // ---- tenants ----
  {
    name: "tenants_web_tenant_select",
    table: "tenants",
    permissive: true,
    command: "SELECT",
    roles: ["app_web"],
    using: "(SELECT app.scope_kind()) = 'tenant' AND id = (SELECT app.current_tenant_id())",
  },
  {
    name: "tenants_web_tenant_update",
    table: "tenants",
    permissive: true,
    command: "UPDATE",
    roles: ["app_web"],
    using: "(SELECT app.scope_kind()) = 'tenant' AND id = (SELECT app.current_tenant_id())",
    withCheck: "id = (SELECT app.current_tenant_id())",
  },
  {
    name: "tenants_web_user_bridge_select",
    table: "tenants",
    permissive: true,
    command: "SELECT",
    roles: ["app_web"],
    using: `(SELECT app.scope_kind()) = 'user' AND (
      EXISTS (SELECT 1 FROM public.tenant_members tm WHERE tm.tenant_id = tenants.id AND tm.user_id = (SELECT app.current_user_id()))
      OR EXISTS (SELECT 1 FROM public.tenant_invitations ti WHERE ti.tenant_id = tenants.id AND ti.status = 'pending' AND ti.email = (SELECT u.email FROM public.users u WHERE u.id = (SELECT app.current_user_id())))
    )`,
  },
  {
    name: "tenants_web_invite_select",
    table: "tenants",
    permissive: true,
    command: "SELECT",
    roles: ["app_web"],
    using: "(SELECT app.scope_kind()) = 'invite' AND id = (SELECT app.current_tenant_id())",
  },
  {
    name: "tenants_worker_system_select",
    table: "tenants",
    permissive: true,
    command: "SELECT",
    roles: ["app_worker"],
    using:
      "(SELECT app.scope_kind()) = 'system' AND id = (SELECT app.current_tenant_id()) AND (SELECT app.system_entry_proven())",
  },
  {
    name: "tenants_invariant_select",
    table: "tenants",
    permissive: true,
    command: "SELECT",
    roles: ["invariant_owner"],
    using: "true",
  },
  {
    name: "tenants_invariant_insert",
    table: "tenants",
    permissive: true,
    command: "INSERT",
    roles: ["invariant_owner"],
    withCheck: "true",
  },
  {
    name: "tenants_invariant_update",
    table: "tenants",
    permissive: true,
    command: "UPDATE",
    roles: ["invariant_owner"],
    using: "true",
    withCheck: "true",
  },
  {
    name: "tenants_audit_select",
    table: "tenants",
    permissive: true,
    command: "SELECT",
    roles: ["audit_writer"],
    using: "true",
  },
  {
    name: "tenants_purge_select",
    table: "tenants",
    permissive: true,
    command: "SELECT",
    roles: ["purge_owner"],
    using: "id = (SELECT app.current_tenant_id())",
  },
  {
    name: "tenants_purge_delete",
    table: "tenants",
    permissive: true,
    command: "DELETE",
    roles: ["purge_owner"],
    using: "id = (SELECT app.current_tenant_id())",
  },
  {
    name: "tenants_web_scope_ceiling",
    table: "tenants",
    permissive: false,
    command: "ALL",
    roles: ["app_web"],
    using: `${WEB_PROVEN} AND CASE (SELECT app.scope_kind())
      WHEN 'tenant' THEN id = (SELECT app.current_tenant_id())
      WHEN 'user' THEN EXISTS (SELECT 1 FROM public.tenant_members tm WHERE tm.tenant_id = tenants.id AND tm.user_id = (SELECT app.current_user_id()))
        OR EXISTS (SELECT 1 FROM public.tenant_invitations ti WHERE ti.tenant_id = tenants.id AND ti.status = 'pending' AND ti.email = (SELECT u.email FROM public.users u WHERE u.id = (SELECT app.current_user_id())))
      WHEN 'invite' THEN id = (SELECT app.current_tenant_id())
      ELSE false
    END`,
    withCheck: `${WEB_PROVEN} AND CASE (SELECT app.scope_kind())
      WHEN 'tenant' THEN id = (SELECT app.current_tenant_id())
      ELSE false
    END`,
  },
  {
    name: "tenants_worker_scope_ceiling",
    table: "tenants",
    permissive: false,
    command: "ALL",
    roles: ["app_worker"],
    using: `CASE (SELECT app.scope_kind())
      WHEN 'system' THEN id = (SELECT app.current_tenant_id()) AND (SELECT app.system_entry_proven())
      ELSE false
    END`,
    withCheck: "false",
  },

  // ---- tenant_members ----
  {
    name: "tenant_members_web_tenant_select",
    table: "tenant_members",
    permissive: true,
    command: "SELECT",
    roles: ["app_web"],
    using: TENANT_EQ,
  },
  {
    name: "tenant_members_web_tenant_insert",
    table: "tenant_members",
    permissive: true,
    command: "INSERT",
    roles: ["app_web"],
    withCheck: `${TENANT_EQ} AND (SELECT app.actor_role()) = 'owner'`,
  },
  {
    name: "tenant_members_web_tenant_update",
    table: "tenant_members",
    permissive: true,
    command: "UPDATE",
    roles: ["app_web"],
    using: `${TENANT_EQ} AND (SELECT app.actor_role()) = 'owner'`,
    withCheck: "tenant_id = (SELECT app.current_tenant_id())",
  },
  {
    name: "tenant_members_web_tenant_delete",
    table: "tenant_members",
    permissive: true,
    command: "DELETE",
    roles: ["app_web"],
    using: `${TENANT_EQ} AND (SELECT app.actor_role()) = 'owner'`,
  },
  {
    name: "tenant_members_web_user_bridge_select",
    table: "tenant_members",
    permissive: true,
    command: "SELECT",
    roles: ["app_web"],
    using: "(SELECT app.scope_kind()) = 'user' AND user_id = (SELECT app.current_user_id())",
  },
  {
    name: "tenant_members_web_invite_select",
    table: "tenant_members",
    permissive: true,
    command: "SELECT",
    roles: ["app_web"],
    using:
      "(SELECT app.scope_kind()) = 'invite' AND tenant_id = (SELECT app.current_tenant_id()) AND user_id = (SELECT app.current_user_id())",
  },
  {
    name: "tenant_members_web_invite_insert",
    table: "tenant_members",
    permissive: true,
    command: "INSERT",
    roles: ["app_web"],
    // The inserted role is bound to the verified, live invitation's role (no member -> owner escalation).
    withCheck: `(SELECT app.scope_kind()) = 'invite' AND tenant_id = (SELECT app.current_tenant_id()) AND user_id = (SELECT app.current_user_id())
      AND EXISTS (SELECT 1 FROM public.tenant_invitations ti WHERE ti.tenant_id = tenant_members.tenant_id AND ti.id = (SELECT app.invite_id()) AND ti.role = tenant_members.role AND ti.expires_at > pg_catalog.now()
        AND (ti.status = 'pending' OR (ti.status = 'accepted' AND ti.accepted_at = pg_catalog.now())))`,
  },
  {
    name: "tenant_members_worker_system_select",
    table: "tenant_members",
    permissive: true,
    command: "SELECT",
    roles: ["app_worker"],
    using: SYSTEM_EQ,
  },
  {
    name: "tenant_members_invariant_select",
    table: "tenant_members",
    permissive: true,
    command: "SELECT",
    roles: ["invariant_owner"],
    using: "true",
  },
  {
    name: "tenant_members_invariant_insert",
    table: "tenant_members",
    permissive: true,
    command: "INSERT",
    roles: ["invariant_owner"],
    withCheck: "true",
  },
  {
    name: "tenant_members_purge_select",
    table: "tenant_members",
    permissive: true,
    command: "SELECT",
    roles: ["purge_owner"],
    using: PURGE_EQ,
  },
  {
    name: "tenant_members_purge_delete",
    table: "tenant_members",
    permissive: true,
    command: "DELETE",
    roles: ["purge_owner"],
    using: PURGE_EQ,
  },
  {
    name: "tenant_members_web_scope_ceiling",
    table: "tenant_members",
    permissive: false,
    command: "ALL",
    roles: ["app_web"],
    using: `${WEB_PROVEN} AND CASE (SELECT app.scope_kind())
      WHEN 'tenant' THEN tenant_id = (SELECT app.current_tenant_id())
      WHEN 'user' THEN user_id = (SELECT app.current_user_id())
      WHEN 'invite' THEN tenant_id = (SELECT app.current_tenant_id()) AND user_id = (SELECT app.current_user_id())
      ELSE false
    END`,
    withCheck: `${WEB_PROVEN} AND CASE (SELECT app.scope_kind())
      WHEN 'tenant' THEN tenant_id = (SELECT app.current_tenant_id())
      WHEN 'invite' THEN tenant_id = (SELECT app.current_tenant_id()) AND user_id = (SELECT app.current_user_id())
      ELSE false
    END`,
  },
  {
    name: "tenant_members_worker_scope_ceiling",
    table: "tenant_members",
    permissive: false,
    command: "ALL",
    roles: ["app_worker"],
    using: `CASE (SELECT app.scope_kind())
      WHEN 'system' THEN tenant_id = (SELECT app.current_tenant_id()) AND (SELECT app.system_entry_proven())
      ELSE false
    END`,
    withCheck: "false",
  },

  // ---- tenant_invitations ----
  {
    name: "tenant_invitations_web_tenant_select",
    table: "tenant_invitations",
    permissive: true,
    command: "SELECT",
    roles: ["app_web"],
    using: TENANT_EQ,
  },
  {
    name: "tenant_invitations_web_tenant_insert",
    table: "tenant_invitations",
    permissive: true,
    command: "INSERT",
    roles: ["app_web"],
    withCheck: `${TENANT_EQ} AND (SELECT app.actor_role()) = 'owner'`,
  },
  {
    name: "tenant_invitations_web_tenant_update",
    table: "tenant_invitations",
    permissive: true,
    command: "UPDATE",
    roles: ["app_web"],
    using: `${TENANT_EQ} AND (SELECT app.actor_role()) = 'owner'`,
    withCheck: "tenant_id = (SELECT app.current_tenant_id())",
  },
  {
    name: "tenant_invitations_web_user_bridge_select",
    table: "tenant_invitations",
    permissive: true,
    command: "SELECT",
    roles: ["app_web"],
    using:
      "(SELECT app.scope_kind()) = 'user' AND status = 'pending' AND EXISTS (SELECT 1 FROM public.users u WHERE u.id = (SELECT app.current_user_id()) AND u.email = tenant_invitations.email)",
  },
  {
    name: "tenant_invitations_web_invite_select",
    table: "tenant_invitations",
    permissive: true,
    command: "SELECT",
    roles: ["app_web"],
    using:
      "(SELECT app.scope_kind()) = 'invite' AND tenant_id = (SELECT app.current_tenant_id()) AND id = (SELECT app.invite_id())",
  },
  {
    name: "tenant_invitations_web_invite_update",
    table: "tenant_invitations",
    permissive: true,
    command: "UPDATE",
    roles: ["app_web"],
    using:
      "(SELECT app.scope_kind()) = 'invite' AND tenant_id = (SELECT app.current_tenant_id()) AND id = (SELECT app.invite_id())",
    withCheck: "tenant_id = (SELECT app.current_tenant_id()) AND id = (SELECT app.invite_id())",
  },
  {
    name: "tenant_invitations_worker_system_select",
    table: "tenant_invitations",
    permissive: true,
    command: "SELECT",
    roles: ["app_worker"],
    using: SYSTEM_EQ,
  },
  {
    name: "tenant_invitations_invariant_select",
    table: "tenant_invitations",
    permissive: true,
    command: "SELECT",
    roles: ["invariant_owner"],
    using: "true",
  },
  {
    name: "tenant_invitations_purge_select",
    table: "tenant_invitations",
    permissive: true,
    command: "SELECT",
    roles: ["purge_owner"],
    using: PURGE_EQ,
  },
  {
    name: "tenant_invitations_purge_delete",
    table: "tenant_invitations",
    permissive: true,
    command: "DELETE",
    roles: ["purge_owner"],
    using: PURGE_EQ,
  },
  {
    name: "tenant_invitations_web_scope_ceiling",
    table: "tenant_invitations",
    permissive: false,
    command: "ALL",
    roles: ["app_web"],
    using: `${WEB_PROVEN} AND CASE (SELECT app.scope_kind())
      WHEN 'tenant' THEN tenant_id = (SELECT app.current_tenant_id())
      WHEN 'user' THEN status = 'pending' AND EXISTS (SELECT 1 FROM public.users u WHERE u.id = (SELECT app.current_user_id()) AND u.email = tenant_invitations.email)
      WHEN 'invite' THEN tenant_id = (SELECT app.current_tenant_id()) AND id = (SELECT app.invite_id())
      ELSE false
    END`,
    withCheck: `${WEB_PROVEN} AND CASE (SELECT app.scope_kind())
      WHEN 'tenant' THEN tenant_id = (SELECT app.current_tenant_id())
      WHEN 'invite' THEN tenant_id = (SELECT app.current_tenant_id()) AND id = (SELECT app.invite_id())
      ELSE false
    END`,
  },
  {
    name: "tenant_invitations_worker_scope_ceiling",
    table: "tenant_invitations",
    permissive: false,
    command: "ALL",
    roles: ["app_worker"],
    using: `CASE (SELECT app.scope_kind())
      WHEN 'system' THEN tenant_id = (SELECT app.current_tenant_id()) AND (SELECT app.system_entry_proven())
      ELSE false
    END`,
    withCheck: "false",
  },

  // ---- system_access_log ----
  {
    name: "system_access_log_worker_select",
    table: "system_access_log",
    permissive: true,
    command: "SELECT",
    roles: ["app_worker"],
    using: SYSTEM_EQ,
  },
  {
    name: "system_access_log_audit_select",
    table: "system_access_log",
    permissive: true,
    command: "SELECT",
    roles: ["audit_writer"],
    using: "true",
  },
  {
    name: "system_access_log_audit_insert",
    table: "system_access_log",
    permissive: true,
    command: "INSERT",
    roles: ["audit_writer"],
    withCheck: "true",
  },
  {
    name: "system_access_log_retention_select",
    table: "system_access_log",
    permissive: true,
    command: "SELECT",
    roles: ["retention_owner"],
    using: "entered_at < pg_catalog.now() - interval '365 days'",
  },
  {
    name: "system_access_log_retention_delete",
    table: "system_access_log",
    permissive: true,
    command: "DELETE",
    roles: ["retention_owner"],
    using: "entered_at < pg_catalog.now() - interval '365 days'",
  },
  {
    name: "system_access_log_purge_select",
    table: "system_access_log",
    permissive: true,
    command: "SELECT",
    roles: ["purge_owner"],
    using: PURGE_EQ,
  },
  {
    name: "system_access_log_purge_delete",
    table: "system_access_log",
    permissive: true,
    command: "DELETE",
    roles: ["purge_owner"],
    using: PURGE_EQ,
  },
  {
    name: "system_access_log_web_scope_ceiling",
    table: "system_access_log",
    permissive: false,
    command: "ALL",
    roles: ["app_web"],
    using: "false",
    withCheck: "false",
  },
  {
    name: "system_access_log_worker_scope_ceiling",
    table: "system_access_log",
    permissive: false,
    command: "ALL",
    roles: ["app_worker"],
    using: `CASE (SELECT app.scope_kind())
      WHEN 'system' THEN tenant_id = (SELECT app.current_tenant_id()) AND (SELECT app.system_entry_proven())
      ELSE false
    END`,
    withCheck: "false",
  },

  // ---- outbox_messages ----
  {
    name: "outbox_messages_web_insert",
    table: "outbox_messages",
    permissive: true,
    command: "INSERT",
    roles: ["app_web"],
    withCheck:
      "(SELECT app.scope_kind()) IN ('tenant', 'invite') AND tenant_id = (SELECT app.current_tenant_id())",
  },
  {
    name: "outbox_messages_worker_select",
    table: "outbox_messages",
    permissive: true,
    command: "SELECT",
    roles: ["app_worker"],
    using: `(SELECT app.scope_kind()) = 'worker' OR (${SYSTEM_EQ})`,
  },
  {
    name: "outbox_messages_worker_update",
    table: "outbox_messages",
    permissive: true,
    command: "UPDATE",
    roles: ["app_worker"],
    using: `(SELECT app.scope_kind()) = 'worker' OR (${SYSTEM_EQ})`,
    withCheck: `(SELECT app.scope_kind()) = 'worker' OR (${SYSTEM_EQ})`,
  },
  {
    name: "outbox_messages_worker_system_insert",
    table: "outbox_messages",
    permissive: true,
    command: "INSERT",
    roles: ["app_worker"],
    withCheck: SYSTEM_EQ,
  },
  {
    name: "outbox_messages_retention_select",
    table: "outbox_messages",
    permissive: true,
    command: "SELECT",
    roles: ["retention_owner"],
    using:
      "created_at < pg_catalog.now() - interval '30 days' AND status IN ('delivered', 'failed')",
  },
  {
    name: "outbox_messages_retention_delete",
    table: "outbox_messages",
    permissive: true,
    command: "DELETE",
    roles: ["retention_owner"],
    using:
      "created_at < pg_catalog.now() - interval '30 days' AND status IN ('delivered', 'failed')",
  },
  {
    name: "outbox_messages_purge_select",
    table: "outbox_messages",
    permissive: true,
    command: "SELECT",
    roles: ["purge_owner"],
    using: PURGE_EQ,
  },
  {
    name: "outbox_messages_purge_delete",
    table: "outbox_messages",
    permissive: true,
    command: "DELETE",
    roles: ["purge_owner"],
    using: PURGE_EQ,
  },
  {
    name: "outbox_messages_web_scope_ceiling",
    table: "outbox_messages",
    permissive: false,
    command: "ALL",
    roles: ["app_web"],
    using: "false",
    withCheck: `${WEB_PROVEN} AND (SELECT app.scope_kind()) IN ('tenant', 'invite') AND tenant_id = (SELECT app.current_tenant_id())`,
  },
  {
    name: "outbox_messages_worker_scope_ceiling",
    table: "outbox_messages",
    permissive: false,
    command: "ALL",
    roles: ["app_worker"],
    using: `CASE (SELECT app.scope_kind())
      WHEN 'worker' THEN true
      WHEN 'system' THEN tenant_id = (SELECT app.current_tenant_id()) AND (SELECT app.system_entry_proven())
      ELSE false
    END`,
    withCheck: `CASE (SELECT app.scope_kind())
      WHEN 'worker' THEN true
      WHEN 'system' THEN tenant_id = (SELECT app.current_tenant_id()) AND (SELECT app.system_entry_proven())
      ELSE false
    END`,
  },

  // ---- webhook_events ----
  {
    name: "webhook_events_worker_select",
    table: "webhook_events",
    permissive: true,
    command: "SELECT",
    roles: ["app_worker"],
    using: "(SELECT app.scope_kind()) IN ('worker', 'system')",
  },
  {
    name: "webhook_events_worker_insert",
    table: "webhook_events",
    permissive: true,
    command: "INSERT",
    roles: ["app_worker"],
    withCheck: "(SELECT app.scope_kind()) IN ('worker', 'system')",
  },
  {
    name: "webhook_events_retention_select",
    table: "webhook_events",
    permissive: true,
    command: "SELECT",
    roles: ["retention_owner"],
    using: "received_at < pg_catalog.now() - interval '90 days'",
  },
  {
    name: "webhook_events_retention_delete",
    table: "webhook_events",
    permissive: true,
    command: "DELETE",
    roles: ["retention_owner"],
    using: "received_at < pg_catalog.now() - interval '90 days'",
  },
  {
    name: "webhook_events_web_scope_ceiling",
    table: "webhook_events",
    permissive: false,
    command: "ALL",
    roles: ["app_web"],
    using: "false",
    withCheck: "false",
  },
  {
    name: "webhook_events_worker_scope_ceiling",
    table: "webhook_events",
    permissive: false,
    command: "ALL",
    roles: ["app_worker"],
    using: "(SELECT app.scope_kind()) IN ('worker', 'system')",
    withCheck: "(SELECT app.scope_kind()) IN ('worker', 'system')",
  },

  // ---- ledger_accounts (plus worker lock-only FOR SHARE policy) ----
  ...standardTenantPolicies("ledger_accounts", {
    webInsert: true,
    webUpdate: true,
    invariantSelect: true,
    invariantLock: true,
  }),
  {
    name: "ledger_accounts_worker_system_lock",
    table: "ledger_accounts",
    permissive: true,
    command: "UPDATE",
    roles: ["app_worker"],
    using: SYSTEM_EQ,
    withCheck: "false",
  },

  // ---- ledger_transactions (strict actor attribution on INSERT) ----
  {
    name: "ledger_transactions_web_tenant_select",
    table: "ledger_transactions",
    permissive: true,
    command: "SELECT",
    roles: ["app_web"],
    using: TENANT_EQ,
  },
  {
    name: "ledger_transactions_web_tenant_insert",
    table: "ledger_transactions",
    permissive: true,
    command: "INSERT",
    roles: ["app_web"],
    withCheck: `${TENANT_EQ} AND ${ROLE_WRITER} AND recorded_by_user_id = (SELECT app.current_user_id()) AND recorded_by_actor IS NULL`,
  },
  {
    name: "ledger_transactions_worker_system_select",
    table: "ledger_transactions",
    permissive: true,
    command: "SELECT",
    roles: ["app_worker"],
    using: SYSTEM_EQ,
  },
  {
    name: "ledger_transactions_worker_system_insert",
    table: "ledger_transactions",
    permissive: true,
    command: "INSERT",
    roles: ["app_worker"],
    withCheck: `${SYSTEM_EQ} AND recorded_by_actor = (SELECT app.system_actor()) AND recorded_by_user_id IS NULL`,
  },
  {
    name: "ledger_transactions_invariant_select",
    table: "ledger_transactions",
    permissive: true,
    command: "SELECT",
    roles: ["invariant_owner"],
    using: "true",
  },
  {
    name: "ledger_transactions_invariant_lock",
    table: "ledger_transactions",
    permissive: true,
    command: "UPDATE",
    roles: ["invariant_owner"],
    using: "true",
    withCheck: "false",
  },
  {
    name: "ledger_transactions_purge_select",
    table: "ledger_transactions",
    permissive: true,
    command: "SELECT",
    roles: ["purge_owner"],
    using: PURGE_EQ,
  },
  {
    name: "ledger_transactions_purge_delete",
    table: "ledger_transactions",
    permissive: true,
    command: "DELETE",
    roles: ["purge_owner"],
    using: PURGE_EQ,
  },
  {
    name: "ledger_transactions_web_scope_ceiling",
    table: "ledger_transactions",
    permissive: false,
    command: "ALL",
    roles: ["app_web"],
    using: `${WEB_PROVEN} AND ${TENANT_EQ}`,
    withCheck: `${WEB_PROVEN} AND ${TENANT_EQ}`,
  },
  {
    name: "ledger_transactions_worker_scope_ceiling",
    table: "ledger_transactions",
    permissive: false,
    command: "ALL",
    roles: ["app_worker"],
    using: SYSTEM_EQ,
    withCheck: SYSTEM_EQ,
  },

  // ---- ledger_entries ----
  ...standardTenantPolicies("ledger_entries", {
    webInsert: true,
    workerInsert: true,
    invariantSelect: true,
  }),

  // ---- command_receipts (polymorphic scope_kind) ----
  {
    name: "command_receipts_web_tenant_select",
    table: "command_receipts",
    permissive: true,
    command: "SELECT",
    roles: ["app_web"],
    using: `${TENANT_EQ} AND scope_kind = 'tenant' AND (principal_key IS NULL OR principal_key = 'user:' || (SELECT app.current_user_id())::text)`,
  },
  {
    name: "command_receipts_web_tenant_insert",
    table: "command_receipts",
    permissive: true,
    command: "INSERT",
    roles: ["app_web"],
    withCheck: `${TENANT_EQ} AND scope_kind = 'tenant' AND (principal_key IS NULL OR principal_key = 'user:' || (SELECT app.current_user_id())::text)`,
  },
  {
    name: "command_receipts_worker_system_select",
    table: "command_receipts",
    permissive: true,
    command: "SELECT",
    roles: ["app_worker"],
    using: `${SYSTEM_EQ} AND scope_kind = 'system' AND (principal_key IS NULL OR principal_key = 'actor:' || (SELECT app.system_actor()))`,
  },
  {
    name: "command_receipts_worker_system_insert",
    table: "command_receipts",
    permissive: true,
    command: "INSERT",
    roles: ["app_worker"],
    withCheck: `${SYSTEM_EQ} AND scope_kind = 'system' AND (principal_key IS NULL OR principal_key = 'actor:' || (SELECT app.system_actor()))`,
  },
  {
    name: "command_receipts_retention_select",
    table: "command_receipts",
    permissive: true,
    command: "SELECT",
    roles: ["retention_owner"],
    using: "created_at < pg_catalog.now() - interval '30 days'",
  },
  {
    name: "command_receipts_retention_delete",
    table: "command_receipts",
    permissive: true,
    command: "DELETE",
    roles: ["retention_owner"],
    using: "created_at < pg_catalog.now() - interval '30 days'",
  },
  {
    name: "command_receipts_purge_select",
    table: "command_receipts",
    permissive: true,
    command: "SELECT",
    roles: ["purge_owner"],
    using: PURGE_EQ,
  },
  {
    name: "command_receipts_purge_delete",
    table: "command_receipts",
    permissive: true,
    command: "DELETE",
    roles: ["purge_owner"],
    using: PURGE_EQ,
  },
  {
    name: "command_receipts_web_scope_ceiling",
    table: "command_receipts",
    permissive: false,
    command: "ALL",
    roles: ["app_web"],
    using: `${WEB_PROVEN} AND ${TENANT_EQ} AND scope_kind = 'tenant' AND (principal_key IS NULL OR principal_key = 'user:' || (SELECT app.current_user_id())::text)`,
    withCheck: `${WEB_PROVEN} AND ${TENANT_EQ} AND scope_kind = 'tenant' AND (principal_key IS NULL OR principal_key = 'user:' || (SELECT app.current_user_id())::text)`,
  },
  {
    name: "command_receipts_worker_scope_ceiling",
    table: "command_receipts",
    permissive: false,
    command: "ALL",
    roles: ["app_worker"],
    using: `${SYSTEM_EQ} AND scope_kind = 'system' AND (principal_key IS NULL OR principal_key = 'actor:' || (SELECT app.system_actor()))`,
    withCheck: `${SYSTEM_EQ} AND scope_kind = 'system' AND (principal_key IS NULL OR principal_key = 'actor:' || (SELECT app.system_actor()))`,
  },

  // ---- proposals (tenant + share) ----
  {
    name: "proposals_web_tenant_select",
    table: "proposals",
    permissive: true,
    command: "SELECT",
    roles: ["app_web"],
    using: TENANT_EQ,
  },
  {
    name: "proposals_web_tenant_insert",
    table: "proposals",
    permissive: true,
    command: "INSERT",
    roles: ["app_web"],
    withCheck: `${TENANT_EQ} AND ${ROLE_WRITER}`,
  },
  {
    name: "proposals_web_tenant_update",
    table: "proposals",
    permissive: true,
    command: "UPDATE",
    roles: ["app_web"],
    using: `${TENANT_EQ} AND ${ROLE_WRITER}`,
    withCheck: "tenant_id = (SELECT app.current_tenant_id())",
  },
  {
    name: "proposals_web_share_select",
    table: "proposals",
    permissive: true,
    command: "SELECT",
    roles: ["app_web"],
    using:
      "(SELECT app.scope_kind()) = 'share' AND tenant_id = (SELECT app.current_tenant_id()) AND id = (SELECT app.share_proposal_id())",
  },
  {
    name: "proposals_worker_system_select",
    table: "proposals",
    permissive: true,
    command: "SELECT",
    roles: ["app_worker"],
    using: SYSTEM_EQ,
  },
  {
    name: "proposals_invariant_select",
    table: "proposals",
    permissive: true,
    command: "SELECT",
    roles: ["invariant_owner"],
    using: "true",
  },
  {
    name: "proposals_invariant_update",
    table: "proposals",
    permissive: true,
    command: "UPDATE",
    roles: ["invariant_owner"],
    using: "true",
    withCheck: "true",
  },
  {
    name: "proposals_purge_select",
    table: "proposals",
    permissive: true,
    command: "SELECT",
    roles: ["purge_owner"],
    using: PURGE_EQ,
  },
  {
    name: "proposals_purge_delete",
    table: "proposals",
    permissive: true,
    command: "DELETE",
    roles: ["purge_owner"],
    using: PURGE_EQ,
  },
  {
    name: "proposals_web_scope_ceiling",
    table: "proposals",
    permissive: false,
    command: "ALL",
    roles: ["app_web"],
    using: `${WEB_PROVEN} AND CASE (SELECT app.scope_kind())
      WHEN 'tenant' THEN tenant_id = (SELECT app.current_tenant_id())
      WHEN 'share' THEN tenant_id = (SELECT app.current_tenant_id()) AND id = (SELECT app.share_proposal_id())
      ELSE false
    END`,
    withCheck: `${WEB_PROVEN} AND CASE (SELECT app.scope_kind())
      WHEN 'tenant' THEN tenant_id = (SELECT app.current_tenant_id())
      ELSE false
    END`,
  },
  {
    name: "proposals_worker_scope_ceiling",
    table: "proposals",
    permissive: false,
    command: "ALL",
    roles: ["app_worker"],
    using: SYSTEM_EQ,
    withCheck: "false",
  },

  // ---- proposal_lines (tenant + share) ----
  {
    name: "proposal_lines_web_tenant_select",
    table: "proposal_lines",
    permissive: true,
    command: "SELECT",
    roles: ["app_web"],
    using: TENANT_EQ,
  },
  {
    name: "proposal_lines_web_tenant_insert",
    table: "proposal_lines",
    permissive: true,
    command: "INSERT",
    roles: ["app_web"],
    withCheck: `${TENANT_EQ} AND ${ROLE_WRITER}`,
  },
  {
    name: "proposal_lines_web_tenant_update",
    table: "proposal_lines",
    permissive: true,
    command: "UPDATE",
    roles: ["app_web"],
    using: `${TENANT_EQ} AND ${ROLE_WRITER}`,
    withCheck: "tenant_id = (SELECT app.current_tenant_id())",
  },
  {
    name: "proposal_lines_web_tenant_delete",
    table: "proposal_lines",
    permissive: true,
    command: "DELETE",
    roles: ["app_web"],
    using: `${TENANT_EQ} AND ${ROLE_WRITER}`,
  },
  {
    name: "proposal_lines_web_share_select",
    table: "proposal_lines",
    permissive: true,
    command: "SELECT",
    roles: ["app_web"],
    using:
      "(SELECT app.scope_kind()) = 'share' AND tenant_id = (SELECT app.current_tenant_id()) AND proposal_id = (SELECT app.share_proposal_id())",
  },
  {
    name: "proposal_lines_worker_system_select",
    table: "proposal_lines",
    permissive: true,
    command: "SELECT",
    roles: ["app_worker"],
    using: SYSTEM_EQ,
  },
  {
    name: "proposal_lines_purge_select",
    table: "proposal_lines",
    permissive: true,
    command: "SELECT",
    roles: ["purge_owner"],
    using: PURGE_EQ,
  },
  {
    name: "proposal_lines_purge_delete",
    table: "proposal_lines",
    permissive: true,
    command: "DELETE",
    roles: ["purge_owner"],
    using: PURGE_EQ,
  },
  {
    name: "proposal_lines_web_scope_ceiling",
    table: "proposal_lines",
    permissive: false,
    command: "ALL",
    roles: ["app_web"],
    using: `${WEB_PROVEN} AND CASE (SELECT app.scope_kind())
      WHEN 'tenant' THEN tenant_id = (SELECT app.current_tenant_id())
      WHEN 'share' THEN tenant_id = (SELECT app.current_tenant_id()) AND proposal_id = (SELECT app.share_proposal_id())
      ELSE false
    END`,
    withCheck: `${WEB_PROVEN} AND CASE (SELECT app.scope_kind())
      WHEN 'tenant' THEN tenant_id = (SELECT app.current_tenant_id())
      ELSE false
    END`,
  },
  {
    name: "proposal_lines_worker_scope_ceiling",
    table: "proposal_lines",
    permissive: false,
    command: "ALL",
    roles: ["app_worker"],
    using: SYSTEM_EQ,
    withCheck: "false",
  },

  // ---- export_batches, credit_adjustments, export_batch_items ----
  ...standardTenantPolicies("export_batches", {
    webInsert: true,
    webUpdate: true,
    invariantSelect: true,
    invariantLock: true,
  }),
  ...standardTenantPolicies("credit_adjustments", {
    webInsert: true,
    invariantSelect: true,
  }),
  ...standardTenantPolicies("export_batch_items", {
    webInsert: true,
  }),
];
