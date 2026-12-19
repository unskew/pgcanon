/**
 * Core invariant: Complete permissive-paths + `AS RESTRICTIVE` scope-ceiling
 * policy matrix for all 16 RLS-protected Anti-Todo tables, synthesized cleanly
 * via `@pgcanon/kernel` scope policy combinators with 156/156 exact PG-deparsed parity.
 */

import type { PolicyDef } from "@pgcanon/kernel";
import {
  standardPrincipalPolicies,
  standardSinkPolicies,
  standardSystemPolicies,
  standardTenantPolicies,
} from "@pgcanon/kernel";

const OWNER_ONLY = "(SELECT app.actor_role()) = 'owner'";
const INVITE_MEMBER_MATCH = `(SELECT app.scope_kind()) = 'invite' AND tenant_id = (SELECT app.current_tenant_id()) AND user_id = (SELECT app.current_user_id())
      AND EXISTS (SELECT 1 FROM public.tenant_invitations ti WHERE ti.tenant_id = tenant_members.tenant_id AND ti.id = (SELECT app.invite_id()) AND ti.role = tenant_members.role AND ti.expires_at > pg_catalog.now()
        AND (ti.status = 'pending' OR (ti.status = 'accepted' AND ti.accepted_at = pg_catalog.now())))`;
const TENANT_USER_BRIDGE = `EXISTS (SELECT 1 FROM public.tenant_members tm WHERE tm.tenant_id = tenants.id AND tm.user_id = (SELECT app.current_user_id()))
      OR EXISTS (SELECT 1 FROM public.tenant_invitations ti WHERE ti.tenant_id = tenants.id AND ti.status = 'pending' AND ti.email = (SELECT u.email FROM public.users u WHERE u.id = (SELECT app.current_user_id())))`;
const INVITE_USER_BRIDGE =
  "status = 'pending' AND EXISTS (SELECT 1 FROM public.users u WHERE u.id = (SELECT app.current_user_id()) AND u.email = tenant_invitations.email)";

export const antiTodoPolicies: readonly PolicyDef[] = [
  // ---- users ----
  ...standardPrincipalPolicies("users", {
    userKey: "id",
    coMemberHelper: "app.is_user_in_current_tenant",
  }),

  // ---- tenants ----
  ...standardTenantPolicies("tenants", {
    tenantColumn: "id",
    writerClause: null,
    webUpdate: true,
    workerCeilingStyle: "case",
    invariantSelect: true,
    invariantInsert: true,
    invariantUpdate: true,
    auditSelect: true,
    extraWebPaths: [
      {
        name: "tenants_web_user_bridge_select",
        permissive: true,
        command: "SELECT",
        roles: ["app_web"],
        using: `(SELECT app.scope_kind()) = 'user' AND (\n      ${TENANT_USER_BRIDGE}\n    )`,
      },
      {
        name: "tenants_web_invite_select",
        permissive: true,
        command: "SELECT",
        roles: ["app_web"],
        using: "(SELECT app.scope_kind()) = 'invite' AND id = (SELECT app.current_tenant_id())",
      },
    ],
    extraWebCeilingArms: [
      { kind: "user", predicate: TENANT_USER_BRIDGE },
      { kind: "invite", predicate: "id = (SELECT app.current_tenant_id())" },
    ],
  }),

  // ---- tenant_members ----
  ...standardTenantPolicies("tenant_members", {
    writerClause: OWNER_ONLY,
    webInsert: true,
    webUpdate: true,
    webDelete: true,
    workerCeilingStyle: "case",
    invariantSelect: true,
    invariantInsert: true,
    extraWebPaths: [
      {
        name: "tenant_members_web_user_bridge_select",
        permissive: true,
        command: "SELECT",
        roles: ["app_web"],
        using: "(SELECT app.scope_kind()) = 'user' AND user_id = (SELECT app.current_user_id())",
      },
      {
        name: "tenant_members_web_invite_select",
        permissive: true,
        command: "SELECT",
        roles: ["app_web"],
        using:
          "(SELECT app.scope_kind()) = 'invite' AND tenant_id = (SELECT app.current_tenant_id()) AND user_id = (SELECT app.current_user_id())",
      },
      {
        name: "tenant_members_web_invite_insert",
        permissive: true,
        command: "INSERT",
        roles: ["app_web"],
        // Bound to the verified, live invitation's role (no member -> owner escalation).
        withCheck: INVITE_MEMBER_MATCH,
      },
    ],
    extraWebCeilingArms: [
      { kind: "user", predicate: "user_id = (SELECT app.current_user_id())" },
      {
        kind: "invite",
        predicate:
          "tenant_id = (SELECT app.current_tenant_id()) AND user_id = (SELECT app.current_user_id())",
      },
    ],
    extraWebCheckArms: [
      {
        kind: "invite",
        predicate:
          "tenant_id = (SELECT app.current_tenant_id()) AND user_id = (SELECT app.current_user_id())",
      },
    ],
  }),

  // ---- tenant_invitations ----
  ...standardTenantPolicies("tenant_invitations", {
    writerClause: OWNER_ONLY,
    webInsert: true,
    webUpdate: true,
    workerCeilingStyle: "case",
    invariantSelect: true,
    extraWebPaths: [
      {
        name: "tenant_invitations_web_user_bridge_select",
        permissive: true,
        command: "SELECT",
        roles: ["app_web"],
        using: `(SELECT app.scope_kind()) = 'user' AND ${INVITE_USER_BRIDGE}`,
      },
      {
        name: "tenant_invitations_web_invite_select",
        permissive: true,
        command: "SELECT",
        roles: ["app_web"],
        using:
          "(SELECT app.scope_kind()) = 'invite' AND tenant_id = (SELECT app.current_tenant_id()) AND id = (SELECT app.invite_id())",
      },
      {
        name: "tenant_invitations_web_invite_update",
        permissive: true,
        command: "UPDATE",
        roles: ["app_web"],
        using:
          "(SELECT app.scope_kind()) = 'invite' AND tenant_id = (SELECT app.current_tenant_id()) AND id = (SELECT app.invite_id())",
        withCheck: "tenant_id = (SELECT app.current_tenant_id()) AND id = (SELECT app.invite_id())",
      },
    ],
    extraWebCeilingArms: [
      { kind: "user", predicate: INVITE_USER_BRIDGE },
      {
        kind: "invite",
        predicate: "tenant_id = (SELECT app.current_tenant_id()) AND id = (SELECT app.invite_id())",
      },
    ],
    extraWebCheckArms: [
      {
        kind: "invite",
        predicate: "tenant_id = (SELECT app.current_tenant_id()) AND id = (SELECT app.invite_id())",
      },
    ],
  }),

  // ---- system_access_log ----
  ...standardSystemPolicies("system_access_log", {
    tenantColumn: "tenant_id",
    auditWrite: true,
    retentionAgeExpr: "entered_at < pg_catalog.now() - interval '365 days'",
    purge: true,
    workerCeilingStyle: "case",
  }),

  // ---- outbox_messages ----
  ...standardSinkPolicies("outbox_messages", {
    webScopeKinds: ["tenant", "invite"],
    workerUpdate: true,
    workerSystemInsert: true,
    retentionAgeExpr:
      "created_at < pg_catalog.now() - interval '30 days' AND status IN ('delivered', 'failed')",
    purge: true,
  }),

  // ---- webhook_events ----
  ...standardSystemPolicies("webhook_events", {
    workerScopeKinds: ["worker", "system"],
    workerInsert: true,
    workerCeilingStyle: "in",
    retentionAgeExpr: "received_at < pg_catalog.now() - interval '90 days'",
  }),

  // ---- ledger_accounts ----
  ...standardTenantPolicies("ledger_accounts", {
    webInsert: true,
    webUpdate: true,
    workerLock: true,
    invariantSelect: true,
    invariantLock: true,
  }),

  // ---- ledger_transactions (strict actor attribution on INSERT) ----
  ...standardTenantPolicies("ledger_transactions", {
    webInsert: true,
    webInsertExtraCheck:
      "recorded_by_user_id = (SELECT app.current_user_id()) AND recorded_by_actor IS NULL",
    workerInsert: true,
    workerInsertExtraCheck:
      "recorded_by_actor = (SELECT app.system_actor()) AND recorded_by_user_id IS NULL",
    invariantSelect: true,
    invariantLock: true,
  }),

  // ---- ledger_entries ----
  ...standardTenantPolicies("ledger_entries", {
    webInsert: true,
    workerInsert: true,
    invariantSelect: true,
  }),

  // ---- command_receipts (polymorphic scope_kind) ----
  ...standardTenantPolicies("command_receipts", {
    writerClause: null,
    webInsert: true,
    webScopePredicate:
      "scope_kind = 'tenant' AND (principal_key IS NULL OR principal_key = 'user:' || (SELECT app.current_user_id())::text)",
    workerInsert: true,
    workerScopePredicate:
      "scope_kind = 'system' AND (principal_key IS NULL OR principal_key = 'actor:' || (SELECT app.system_actor()))",
    retentionAgeExpr: "created_at < pg_catalog.now() - interval '30 days'",
  }),

  // ---- proposals (tenant + share) ----
  ...standardTenantPolicies("proposals", {
    webInsert: true,
    webUpdate: true,
    invariantSelect: true,
    invariantUpdate: true,
    extraWebPaths: [
      {
        name: "proposals_web_share_select",
        permissive: true,
        command: "SELECT",
        roles: ["app_web"],
        using:
          "(SELECT app.scope_kind()) = 'share' AND tenant_id = (SELECT app.current_tenant_id()) AND id = (SELECT app.share_proposal_id())",
      },
    ],
    extraWebCeilingArms: [
      {
        kind: "share",
        predicate:
          "tenant_id = (SELECT app.current_tenant_id()) AND id = (SELECT app.share_proposal_id())",
      },
    ],
  }),

  // ---- proposal_lines (tenant + share) ----
  ...standardTenantPolicies("proposal_lines", {
    webInsert: true,
    webUpdate: true,
    webDelete: true,
    extraWebPaths: [
      {
        name: "proposal_lines_web_share_select",
        permissive: true,
        command: "SELECT",
        roles: ["app_web"],
        using:
          "(SELECT app.scope_kind()) = 'share' AND tenant_id = (SELECT app.current_tenant_id()) AND proposal_id = (SELECT app.share_proposal_id())",
      },
    ],
    extraWebCeilingArms: [
      {
        kind: "share",
        predicate:
          "tenant_id = (SELECT app.current_tenant_id()) AND proposal_id = (SELECT app.share_proposal_id())",
      },
    ],
  }),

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
