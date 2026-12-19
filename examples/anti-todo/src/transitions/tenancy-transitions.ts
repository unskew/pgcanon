/**
 * Core invariant: Declarative `Transition` definitions for Iteration 0a write
 * scenarios (`W0` via `definerTransition`, `W1` via `sqlTransition` + anchor
 * pre-lock + derived `can`/`canApply`, and `W2` via `sqlTransition` powering
 * both `preview` and `apply` from one spec with zero `RETURNING` on `sink`).
 */

import {
  apply,
  asTenant,
  asUser,
  can,
  canApply,
  codecs,
  definerTransition,
  outputShape,
  type PgDriver,
  type PgInstant,
  preview,
  type StandardSchemaV1,
  sqlTransition,
  type TransitionRunOptions,
} from "@pgcanon/kernel";
import { antiTodoGraph } from "../graph/index.js";
import type {
  CreatedInvitationValue,
  InvitationAcceptConstraint,
  InvitationAcceptGuard,
  MemberMutationConstraint,
  MemberMutationGuard,
  TenantRole,
} from "../port.js";

const roleCodec = codecs.enum("owner", "member", "viewer");

// ---------------------------------------------------------------------------
// W0 — Bootstrap Create Tenant + Initial Owner (`definerTransition`)
// ---------------------------------------------------------------------------
export interface CreateTenantInput {
  readonly name: string;
  readonly tenantId?: string;
}

const createTenantSchema: StandardSchemaV1<CreateTenantInput> = {
  "~standard": {
    version: 1,
    vendor: "pgcanon-anti-todo",
    validate(raw) {
      const v = raw as Partial<CreateTenantInput> | null;
      if (!v || typeof v.name !== "string" || v.name.trim() === "") {
        return { issues: [{ path: ["name"], message: "Tenant name must be non-empty" }] };
      }
      return {
        value: {
          name: v.name.trim(),
          ...(v.tenantId !== undefined ? { tenantId: v.tenantId } : {}),
        },
      };
    },
  },
};

export const createTenantTransition = definerTransition<
  CreateTenantInput,
  {
    readonly tenantId: typeof codecs.uuid;
    readonly name: typeof codecs.text;
    readonly ownerCount: typeof codecs.integer;
    readonly createdAt: typeof codecs.timestamptz;
  },
  never,
  "DuplicateTenantId",
  readonly ["user"]
>(antiTodoGraph, {
  name: "w0.create_tenant",
  scopes: ["user"],
  touchesTables: ["tenants", "tenant_members"],
  inputSchema: createTenantSchema,
  output: outputShape({
    tenantId: codecs.uuid,
    name: codecs.text,
    ownerCount: codecs.integer,
    createdAt: codecs.timestamptz,
  }),
  onConstraint: {
    tenants_pkey: "DuplicateTenantId",
  },
  functionName: "app.create_tenant",
  argTypes: ["text", "uuid"],
  args: ({ input }) => [input.name, input.tenantId ?? null],
  selectColumns: [
    { sqlExpr: "tenant_id::text", alias: "tenantId" },
    { sqlExpr: "name", alias: "name" },
    { sqlExpr: "owner_count::text", alias: "ownerCount" },
    { sqlExpr: "created_at", alias: "createdAt" },
  ],
});

// ---------------------------------------------------------------------------
// W1 — Demote / Change Member Role & Remove Member (`sqlTransition` + Anchor Pre-Lock)
// ---------------------------------------------------------------------------
export interface ChangeMemberRoleInput {
  readonly targetUserId: string;
  readonly newRole: TenantRole;
}

export const changeMemberRoleTransition = sqlTransition<
  ChangeMemberRoleInput,
  {
    readonly tenantId: typeof codecs.uuid;
    readonly targetUserId: typeof codecs.uuid;
    readonly previousRole: typeof roleCodec;
    readonly newRole: typeof roleCodec;
  },
  MemberMutationGuard,
  MemberMutationConstraint,
  readonly ["tenant"]
>(antiTodoGraph, {
  name: "w1.change_member_role",
  scopes: ["tenant"],
  requiredRoles: ["owner"],
  touchesTables: ["tenant_members"],
  output: outputShape({
    tenantId: codecs.uuid,
    targetUserId: codecs.uuid,
    previousRole: roleCodec,
    newRole: roleCodec,
  }),
  onConstraint: {
    tenants_last_owner: "LastOwnerViolation",
  },
  locks: ({ runtime }) => [
    {
      kind: "scopeLock",
      table: "tenants",
      where: { id: runtime.tenantId },
      strength: "FOR NO KEY UPDATE",
      assertExactlyOne: true,
    },
  ],
  evaluateCan: async ({ read, runtime, actorRole, target }) => {
    if (actorRole !== "owner") {
      return { allowed: false, reason: { kind: "Forbidden" } };
    }
    if (target.targetUserId === undefined) {
      return { allowed: false, reason: { kind: "NotFound" } };
    }
    const rows = await read.query<{
      readonly target_role: TenantRole | null;
      readonly owner_count: string;
    }>(
      `SELECT target_row.role AS target_role, t.owner_count::text AS owner_count
         FROM public.tenants t
         LEFT JOIN public.tenant_members target_row
           ON target_row.tenant_id = t.id AND target_row.user_id = $2::uuid
        WHERE t.id = $1::uuid`,
      [runtime.tenantId, target.targetUserId],
    );
    const row = rows[0];
    if (row === undefined || row.target_role === null) {
      return { allowed: false, reason: { kind: "NotFound" } };
    }
    if (target.newRole !== undefined && row.target_role === target.newRole) {
      return { allowed: false, reason: { kind: "GuardFailed", guard: "sameRole" } };
    }
    const ownerCount = Number.parseInt(row.owner_count, 10);
    if (row.target_role === "owner" && target.newRole !== "owner" && ownerCount - 1 < 1) {
      return { allowed: false, reason: { kind: "GuardFailed", guard: "lastOwner" } };
    }
    return { allowed: true };
  },
  execute: async ({ runtime, input, queryCte }) => {
    const tenantId = runtime.tenantId ?? "";
    const actorUserId = runtime.userId ?? "";
    const rows = await queryCte(
      "w1.change_member_role",
      [
        {
          name: "tenant_anchor",
          readsTables: ["tenants"],
          sql: "SELECT id, owner_count FROM public.tenants WHERE id = $1::uuid",
          params: [{ value: tenantId, pgType: "uuid" }],
        },
        {
          name: "actor_row",
          readsTables: ["tenant_members"],
          sql: "SELECT role FROM public.tenant_members WHERE tenant_id = $1::uuid AND user_id = $2::uuid",
          params: [
            { value: tenantId, pgType: "uuid" },
            { value: actorUserId, pgType: "uuid" },
          ],
        },
        {
          name: "target_member",
          readsTables: ["tenant_members"],
          locksTable: "tenant_members",
          sql: "SELECT tenant_id, user_id, role FROM public.tenant_members WHERE tenant_id = $1::uuid AND user_id = $2::uuid FOR NO KEY UPDATE",
          params: [
            { value: tenantId, pgType: "uuid" },
            { value: input.targetUserId, pgType: "uuid" },
          ],
        },
        {
          name: "guard_eval",
          readsTables: [],
          sql: `SELECT CASE
            WHEN (SELECT role FROM actor_row) IS DISTINCT FROM 'owner' THEN 'forbidden'
            WHEN NOT EXISTS (SELECT 1 FROM target_member) THEN 'not_found'
            WHEN (SELECT role FROM target_member) = $1::text THEN 'same_role'
            WHEN (SELECT role FROM target_member) = 'owner'
                 AND $1::text <> 'owner'
                 AND (SELECT owner_count FROM tenant_anchor) - 1 < 1 THEN 'last_owner'
            ELSE 'applied'
          END AS outcome`,
          params: [{ value: input.newRole, pgType: "text" }],
        },
        {
          name: "updated_member",
          writesTable: "tenant_members",
          readsTables: [],
          hasReturning: true,
          sql: `UPDATE public.tenant_members tm
            SET role = $1::text
           FROM guard_eval g
          WHERE g.outcome = 'applied'
            AND tm.tenant_id = $2::uuid
            AND tm.user_id = $3::uuid
          RETURNING OLD.role AS previous_role, NEW.role AS new_role`,
          params: [
            { value: input.newRole, pgType: "text" },
            { value: tenantId, pgType: "uuid" },
            { value: input.targetUserId, pgType: "uuid" },
          ],
        },
      ],
      "SELECT g.outcome, u.previous_role, u.new_role FROM guard_eval g LEFT JOIN updated_member u ON true",
    );

    const row = rows[0];
    if (row === undefined) return { kind: "rejected", reason: { kind: "NotFound" } };
    switch (row["outcome"]) {
      case "forbidden":
        return { kind: "rejected", reason: { kind: "Forbidden" } };
      case "not_found":
        return { kind: "rejected", reason: { kind: "NotFound" } };
      case "same_role":
        return { kind: "rejected", reason: { kind: "GuardFailed", guard: "sameRole" } };
      case "last_owner":
        return { kind: "rejected", reason: { kind: "GuardFailed", guard: "lastOwner" } };
      case "applied":
        return {
          kind: "applied",
          value: {
            tenantId,
            targetUserId: input.targetUserId,
            previousRole: roleCodec.decode(row["previous_role"] ?? ""),
            newRole: roleCodec.decode(row["new_role"] ?? ""),
          },
        };
      default:
        return { kind: "rejected", reason: { kind: "NotFound" } };
    }
  },
});

export const removeMemberTransition = sqlTransition<
  { readonly targetUserId: string },
  {
    readonly tenantId: typeof codecs.uuid;
    readonly targetUserId: typeof codecs.uuid;
    readonly previousRole: typeof roleCodec;
  },
  MemberMutationGuard,
  MemberMutationConstraint,
  readonly ["tenant"]
>(antiTodoGraph, {
  name: "w1.remove_member",
  scopes: ["tenant"],
  requiredRoles: ["owner"],
  touchesTables: ["tenant_members"],
  output: outputShape({
    tenantId: codecs.uuid,
    targetUserId: codecs.uuid,
    previousRole: roleCodec,
  }),
  onConstraint: {
    tenants_last_owner: "LastOwnerViolation",
  },
  locks: ({ runtime }) => [
    {
      kind: "scopeLock",
      table: "tenants",
      where: { id: runtime.tenantId },
      strength: "FOR NO KEY UPDATE",
      assertExactlyOne: true,
    },
  ],
  execute: async ({ runtime, input, queryCte }) => {
    const tenantId = runtime.tenantId ?? "";
    const actorUserId = runtime.userId ?? "";
    const rows = await queryCte(
      "w1.remove_member",
      [
        {
          name: "tenant_anchor",
          readsTables: ["tenants"],
          sql: "SELECT id, owner_count FROM public.tenants WHERE id = $1::uuid",
          params: [{ value: tenantId, pgType: "uuid" }],
        },
        {
          name: "actor_row",
          readsTables: ["tenant_members"],
          sql: "SELECT role FROM public.tenant_members WHERE tenant_id = $1::uuid AND user_id = $2::uuid",
          params: [
            { value: tenantId, pgType: "uuid" },
            { value: actorUserId, pgType: "uuid" },
          ],
        },
        {
          name: "target_member",
          readsTables: ["tenant_members"],
          locksTable: "tenant_members",
          sql: "SELECT tenant_id, user_id, role FROM public.tenant_members WHERE tenant_id = $1::uuid AND user_id = $2::uuid FOR UPDATE",
          params: [
            { value: tenantId, pgType: "uuid" },
            { value: input.targetUserId, pgType: "uuid" },
          ],
        },
        {
          name: "guard_eval",
          readsTables: [],
          sql: `SELECT CASE
            WHEN (SELECT role FROM actor_row) IS DISTINCT FROM 'owner' THEN 'forbidden'
            WHEN NOT EXISTS (SELECT 1 FROM target_member) THEN 'not_found'
            WHEN (SELECT role FROM target_member) = 'owner'
                 AND (SELECT owner_count FROM tenant_anchor) - 1 < 1 THEN 'last_owner'
            ELSE 'applied'
          END AS outcome`,
        },
        {
          name: "deleted_member",
          writesTable: "tenant_members",
          readsTables: [],
          hasReturning: true,
          sql: `DELETE FROM public.tenant_members tm
           USING guard_eval g
           WHERE g.outcome = 'applied'
             AND tm.tenant_id = $1::uuid
             AND tm.user_id = $2::uuid
          RETURNING OLD.role AS previous_role`,
          params: [
            { value: tenantId, pgType: "uuid" },
            { value: input.targetUserId, pgType: "uuid" },
          ],
        },
      ],
      "SELECT g.outcome, d.previous_role FROM guard_eval g LEFT JOIN deleted_member d ON true",
    );

    const row = rows[0];
    if (row === undefined) return { kind: "rejected", reason: { kind: "NotFound" } };
    switch (row["outcome"]) {
      case "forbidden":
        return { kind: "rejected", reason: { kind: "Forbidden" } };
      case "not_found":
        return { kind: "rejected", reason: { kind: "NotFound" } };
      case "last_owner":
        return { kind: "rejected", reason: { kind: "GuardFailed", guard: "lastOwner" } };
      case "applied":
        return {
          kind: "applied",
          value: {
            tenantId,
            targetUserId: input.targetUserId,
            previousRole: roleCodec.decode(row["previous_role"] ?? ""),
          },
        };
      default:
        return { kind: "rejected", reason: { kind: "NotFound" } };
    }
  },
});

// ---------------------------------------------------------------------------
// W2 — Accept Invitation (`preview` + `apply` from 1 Spec, ZERO RETURNING on sink!)
// ---------------------------------------------------------------------------
export const acceptInvitationTransition = sqlTransition<
  Record<string, never>,
  {
    readonly tenantId: typeof codecs.uuid;
    readonly tenantName: typeof codecs.text;
    readonly invitationId: typeof codecs.uuid;
    readonly userId: typeof codecs.uuid;
    readonly role: typeof roleCodec;
    readonly acceptedAt: typeof codecs.timestamptz;
    readonly preview: typeof codecs.boolean;
  },
  InvitationAcceptGuard,
  InvitationAcceptConstraint,
  readonly ["invite"]
>(antiTodoGraph, {
  name: "w2.accept_invitation",
  scopes: ["invite"],
  touchesTables: ["tenant_invitations", "tenant_members", "outbox_messages"],
  output: outputShape({
    tenantId: codecs.uuid,
    tenantName: codecs.text,
    invitationId: codecs.uuid,
    userId: codecs.uuid,
    role: roleCodec,
    acceptedAt: codecs.timestamptz,
    preview: codecs.boolean,
  }),
  onConstraint: {
    tenant_members_pkey: "AlreadyMember",
    tenant_invitations_state_machine: "InvalidInvitationState",
  },
  locks: ({ runtime }) => [
    {
      kind: "scopeLock",
      table: "tenant_invitations",
      where: { id: runtime.inviteId },
      strength: "FOR NO KEY UPDATE",
      assertExactlyOne: false,
    },
  ],
  execute: async ({ runtime, preview: isPreview, queryCte }) => {
    const tenantId = runtime.tenantId ?? "";
    const invitationId = runtime.inviteId ?? "";
    const userId = runtime.userId ?? "";

    const rows = await queryCte(
      "w2.accept_invitation",
      [
        {
          name: "target_invitation",
          readsTables: ["tenant_invitations", "tenants"],
          sql: `SELECT ti.tenant_id, ti.id, ti.role, ti.status, ti.expires_at, t.name AS tenant_name
                  FROM public.tenant_invitations ti
                  INNER JOIN public.tenants t ON t.id = ti.tenant_id
                 WHERE ti.tenant_id = $1::uuid AND ti.id = $2::uuid`,
          params: [
            { value: tenantId, pgType: "uuid" },
            { value: invitationId, pgType: "uuid" },
          ],
        },
        {
          name: "existing_member",
          readsTables: ["tenant_members"],
          sql: "SELECT 1 AS present FROM public.tenant_members tm WHERE tm.tenant_id = $1::uuid AND tm.user_id = $2::uuid",
          params: [
            { value: tenantId, pgType: "uuid" },
            { value: userId, pgType: "uuid" },
          ],
        },
        {
          name: "guard_eval",
          readsTables: [],
          sql: `SELECT CASE
            WHEN NOT EXISTS (SELECT 1 FROM target_invitation) THEN 'not_found'
            WHEN (SELECT status FROM target_invitation) = 'accepted' THEN 'already_accepted'
            WHEN (SELECT status FROM target_invitation) = 'revoked' THEN 'revoked'
            WHEN (SELECT expires_at FROM target_invitation) <= pg_catalog.now() THEN 'expired'
            WHEN EXISTS (SELECT 1 FROM existing_member) THEN 'already_member'
            ELSE 'applied'
          END AS outcome,
          (SELECT tenant_name FROM target_invitation) AS tenant_name,
          (SELECT role FROM target_invitation) AS role`,
        },
        {
          name: "accepted_invitation",
          writesTable: "tenant_invitations",
          readsTables: [],
          hasReturning: true,
          sql: `UPDATE public.tenant_invitations ti
             SET status = 'accepted', accepted_at = pg_catalog.now()
            FROM guard_eval g
           WHERE g.outcome = 'applied'
             AND ti.tenant_id = $1::uuid
             AND ti.id = $2::uuid
          RETURNING ti.tenant_id, ti.id, ti.role, app.canonical_instant(NEW.accepted_at) AS accepted_at`,
          params: [
            { value: tenantId, pgType: "uuid" },
            { value: invitationId, pgType: "uuid" },
          ],
        },
        {
          name: "inserted_member",
          writesTable: "tenant_members",
          readsTables: [],
          hasReturning: true,
          sql: `INSERT INTO public.tenant_members (tenant_id, user_id, role)
          SELECT ai.tenant_id, $1::uuid, ai.role FROM accepted_invitation ai
          RETURNING tenant_id, user_id, role`,
          params: [{ value: userId, pgType: "uuid" }],
        },
        {
          name: "emit_outbox",
          writesTable: "outbox_messages",
          readsTables: [],
          hasReturning: false, // ZERO RETURNING on sink!
          sql: `INSERT INTO public.outbox_messages (tenant_id, topic, payload_json)
          SELECT im.tenant_id,
                 'tenant.invitation.accepted'::text,
                 pg_catalog.jsonb_build_object(
                   'tenantId', im.tenant_id::text,
                   'invitationId', $1::uuid::text,
                   'userId', im.user_id::text,
                   'role', im.role
                 )
            FROM inserted_member im`,
          params: [{ value: invitationId, pgType: "uuid" }],
        },
      ],
      "SELECT g.outcome, g.tenant_name, g.role, ai.accepted_at FROM guard_eval g LEFT JOIN accepted_invitation ai ON true",
    );

    const row = rows[0];
    if (row === undefined) return { kind: "rejected", reason: { kind: "NotFound" } };
    switch (row["outcome"]) {
      case "not_found":
        return { kind: "rejected", reason: { kind: "NotFound" } };
      case "already_accepted":
        return { kind: "rejected", reason: { kind: "GuardFailed", guard: "alreadyAccepted" } };
      case "revoked":
        return { kind: "rejected", reason: { kind: "GuardFailed", guard: "revoked" } };
      case "expired":
        return { kind: "rejected", reason: { kind: "GuardFailed", guard: "expired" } };
      case "already_member":
        return { kind: "rejected", reason: { kind: "GuardFailed", guard: "alreadyMember" } };
      case "applied":
        return {
          kind: "applied",
          value: {
            tenantId,
            tenantName: row["tenant_name"] ?? "",
            invitationId,
            userId,
            role: roleCodec.decode(row["role"] ?? ""),
            acceptedAt: codecs.timestamptz.decode(row["accepted_at"] ?? ""),
            preview: isPreview,
          },
        };
      default:
        return { kind: "rejected", reason: { kind: "NotFound" } };
    }
  },
});

export interface CreateInvitationInput {
  readonly email: string;
  readonly role: TenantRole;
  readonly token: string;
  readonly expiresAt: PgInstant;
}

export const createInvitationTransition = sqlTransition<
  CreateInvitationInput,
  {
    readonly tenantId: typeof codecs.uuid;
    readonly invitationId: typeof codecs.uuid;
    readonly email: typeof codecs.text;
    readonly role: typeof roleCodec;
    readonly expiresAt: typeof codecs.timestamptz;
  },
  never,
  "DuplicateToken",
  readonly ["tenant"]
>(antiTodoGraph, {
  name: "w2.create_invitation",
  scopes: ["tenant"],
  requiredRoles: ["owner"],
  touchesTables: ["tenant_invitations"],
  output: outputShape({
    tenantId: codecs.uuid,
    invitationId: codecs.uuid,
    email: codecs.text,
    role: roleCodec,
    expiresAt: codecs.timestamptz,
  }),
  onConstraint: {
    tenant_invitations_tenant_token_unique: "DuplicateToken",
  },
  execute: async ({ runtime, input, queryCte }) => {
    const normalizedEmail = input.email.trim().toLowerCase();
    if (normalizedEmail === "" || input.token.trim() === "") {
      return {
        kind: "rejected",
        reason: {
          kind: "InvalidInput",
          issues: [{ path: ["email"], message: "email and token must be non-empty" }],
        },
      };
    }
    const rows = await queryCte(
      "w2.create_invitation",
      [
        {
          name: "inserted_invitation",
          writesTable: "tenant_invitations",
          readsTables: [],
          hasReturning: true,
          sql: `INSERT INTO public.tenant_invitations (tenant_id, token_hash, email, role, expires_at, created_by)
                VALUES ($1::uuid, app.sha256_hex($2::text), $3::text, $4::text, $5::timestamptz, $6::uuid)
                RETURNING tenant_id::text AS tenant_id, id::text AS id, email, role, app.canonical_instant(expires_at) AS expires_at`,
          params: [
            { value: runtime.tenantId ?? "", pgType: "uuid" },
            { value: input.token, pgType: "text", sensitive: true },
            { value: normalizedEmail, pgType: "text", sensitive: true },
            { value: input.role, pgType: "text" },
            { value: input.expiresAt, pgType: "timestamptz" },
            { value: runtime.userId ?? "", pgType: "uuid" },
          ],
        },
      ],
      "SELECT tenant_id, id, email, role, expires_at FROM inserted_invitation",
    );
    const row = rows[0];
    if (row === undefined) return { kind: "rejected", reason: { kind: "NotFound" } };
    return {
      kind: "applied",
      value: {
        tenantId: row["tenant_id"] ?? "",
        invitationId: row["id"] ?? "",
        email: row["email"] ?? "",
        role: roleCodec.decode(row["role"] ?? ""),
        expiresAt: codecs.timestamptz.decode(row["expires_at"] ?? ""),
      } satisfies CreatedInvitationValue,
    };
  },
});

// Convenience port-shaped runners for W0–W2
export async function runW0Transition(
  webDriver: PgDriver,
  input: { readonly userId: string; readonly name: string; readonly tenantId?: string },
  opts?: TransitionRunOptions,
) {
  return await apply(
    webDriver,
    createTenantTransition,
    asUser(input.userId),
    { name: input.name, ...(input.tenantId !== undefined ? { tenantId: input.tenantId } : {}) },
    opts,
  );
}

export async function runW1ChangeRoleTransition(
  webDriver: PgDriver,
  input: {
    readonly tenantId: string;
    readonly actorUserId: string;
    readonly targetUserId: string;
    readonly newRole: TenantRole;
  },
  opts?: TransitionRunOptions,
) {
  return await apply(
    webDriver,
    changeMemberRoleTransition,
    asTenant(input.tenantId, input.actorUserId),
    { targetUserId: input.targetUserId, newRole: input.newRole },
    opts,
  );
}

export async function runW1RemoveMemberTransition(
  webDriver: PgDriver,
  input: { readonly tenantId: string; readonly actorUserId: string; readonly targetUserId: string },
  opts?: TransitionRunOptions,
) {
  return await apply(
    webDriver,
    removeMemberTransition,
    asTenant(input.tenantId, input.actorUserId),
    { targetUserId: input.targetUserId },
    opts,
  );
}

export async function runW1CanChangeRole(
  webDriver: PgDriver,
  input: {
    readonly tenantId: string;
    readonly actorUserId: string;
    readonly targetUserId: string;
    readonly newRole: TenantRole;
  },
) {
  return await can(
    webDriver,
    changeMemberRoleTransition,
    asTenant(input.tenantId, input.actorUserId),
    {
      targetUserId: input.targetUserId,
      newRole: input.newRole,
    },
  );
}

export async function runW1CanApplyChangeRole(
  webDriver: PgDriver,
  input: {
    readonly tenantId: string;
    readonly actorUserId: string;
    readonly targetUserId: string;
    readonly newRole: TenantRole;
  },
) {
  return await canApply(
    webDriver,
    changeMemberRoleTransition,
    asTenant(input.tenantId, input.actorUserId),
    { targetUserId: input.targetUserId, newRole: input.newRole },
  );
}

export async function runW2PreviewTransition(
  webDriver: PgDriver,
  input: { readonly userId: string; readonly token: string },
  opts?: TransitionRunOptions,
) {
  if (input.token.trim() === "") {
    return {
      status: "rejected" as const,
      reason: {
        kind: "InvalidInput" as const,
        issues: [{ path: ["token"], message: "Invitation token must be non-empty" }],
      },
      metrics: { envelopeRoundTrips: 0, bodyRoundTrips: 0 },
    };
  }
  return await preview(
    webDriver,
    acceptInvitationTransition,
    asUser(input.userId).withInvitation(input.token),
    {},
    opts,
  );
}

export async function runW2AcceptTransition(
  webDriver: PgDriver,
  input: { readonly userId: string; readonly token: string },
  opts?: TransitionRunOptions,
) {
  if (input.token.trim() === "") {
    return {
      status: "rejected" as const,
      reason: {
        kind: "InvalidInput" as const,
        issues: [{ path: ["token"], message: "Invitation token must be non-empty" }],
      },
      metrics: { envelopeRoundTrips: 0, bodyRoundTrips: 0 },
    };
  }
  return await apply(
    webDriver,
    acceptInvitationTransition,
    asUser(input.userId).withInvitation(input.token),
    {},
    opts,
  );
}
