/**
 * Core invariant: W2 powers both `previewAcceptInvitation` (`BEGIN ... SET CONSTRAINTS
 * ALL IMMEDIATE ... ROLLBACK`) and `acceptInvitation` (`COMMIT`) from one SQL spec,
 * verifying user + token inside `app.enter_invitation()`, enforcing linear state
 * transitions, and inserting into `outbox_messages` with ZERO `RETURNING` on `sink`.
 */

import type { PgDriver, PgInstant, TransitionResult } from "@pgcanon/kernel";
import { PgCanonInvariantError } from "@pgcanon/kernel";
import { getBackendPid } from "@pgcanon/kernel/testing";
import type {
  AcceptedInvitationValue,
  CreatedInvitationValue,
  InvitationAcceptConstraint,
  InvitationAcceptGuard,
  OracleCallOptions,
  TenantRole,
  WithMetrics,
} from "../port.js";
import { runWriteTx } from "./envelope.js";

interface AcceptEvalRow {
  readonly outcome:
    | "not_found"
    | "already_accepted"
    | "revoked"
    | "expired"
    | "already_member"
    | "applied";
  readonly tenant_name: string | null;
  readonly role: TenantRole | null;
  readonly accepted_at: string | null;
}

export async function runW2CreateInvitation(
  webDriver: PgDriver,
  input: {
    readonly tenantId: string;
    readonly actorUserId: string;
    readonly email: string;
    readonly role: TenantRole;
    readonly token: string;
    readonly expiresAt: PgInstant;
  },
): Promise<TransitionResult<CreatedInvitationValue, never, "DuplicateToken"> & WithMetrics> {
  const normalizedEmail = input.email.trim().toLowerCase();
  if (normalizedEmail === "" || input.token.trim() === "") {
    return {
      status: "rejected",
      reason: {
        kind: "InvalidInput",
        issues: [{ path: ["email"], message: "email and token must be non-empty" }],
      },
      metrics: { envelopeRoundTrips: 0, bodyRoundTrips: 0 },
    };
  }

  return await runWriteTx(
    webDriver,
    {
      operation: "w2.create_invitation",
      accessMode: "READ WRITE",
      constraintMap: {
        tenant_invitations_tenant_token_unique: "DuplicateToken",
      },
    },
    async (ctx) => {
      await ctx.envelopeQuery(
        `/* pgcanon:op=w2.enter_tenant_user */
         SELECT * FROM app.enter_tenant_user($1::uuid, $2::uuid, ARRAY['owner']::text[])`,
        [input.tenantId, input.actorUserId],
      );

      const res = await ctx.bodyQuery<{
        readonly tenant_id: string;
        readonly id: string;
        readonly email: string;
        readonly role: TenantRole;
        readonly expires_at: string;
      }>(
        `/* pgcanon:op=w2.create_invitation */
         INSERT INTO public.tenant_invitations (
           tenant_id,
           token_hash,
           email,
           role,
           expires_at,
           created_by
         )
         VALUES (
           $1::uuid,
           app.sha256_hex($2::text),
           $3::text,
           $4::text,
           $5::timestamptz,
           $6::uuid
         )
         RETURNING
           tenant_id::text AS tenant_id,
           id::text AS id,
           email,
           role,
           app.canonical_instant(expires_at) AS expires_at`,
        [
          input.tenantId,
          input.token,
          normalizedEmail,
          input.role,
          input.expiresAt,
          input.actorUserId,
        ],
      );

      const row = res.rows[0];
      if (row === undefined) {
        return { status: "rejected", reason: { kind: "NotFound" } };
      }

      return {
        status: "applied",
        value: {
          tenantId: row.tenant_id,
          invitationId: row.id,
          email: row.email,
          role: row.role,
          expiresAt: row.expires_at,
        },
      };
    },
  );
}

async function executeAcceptInvitation(
  webDriver: PgDriver,
  input: { readonly userId: string; readonly token: string },
  mode: "apply" | "preview",
  opts?: OracleCallOptions,
): Promise<
  TransitionResult<AcceptedInvitationValue, InvitationAcceptGuard, InvitationAcceptConstraint> &
    WithMetrics
> {
  if (input.token.trim() === "") {
    return {
      status: "rejected",
      reason: {
        kind: "InvalidInput",
        issues: [{ path: ["token"], message: "Invitation token must be non-empty" }],
      },
      metrics: { envelopeRoundTrips: 0, bodyRoundTrips: 0 },
    };
  }

  return await runWriteTx(
    webDriver,
    {
      operation: mode === "preview" ? "w2.preview_accept_invitation" : "w2.accept_invitation",
      accessMode: "READ WRITE",
      rollbackOnly: mode === "preview",
      ...(mode === "preview" ? { lockTimeoutMs: 500 } : {}),
      constraintMap: {
        tenant_members_pkey: "AlreadyMember",
        tenant_invitations_state_machine: "InvalidInvitationState",
      },
    },
    async (ctx) => {
      const entry = await ctx.envelopeQuery<{
        readonly now_utc: string;
        readonly tenant_id: string;
        readonly invitation_id: string;
      }>(
        `/* pgcanon:op=w2.enter_invitation */
         SELECT now_utc, tenant_id::text AS tenant_id, invitation_id::text AS invitation_id
           FROM app.enter_invitation($1::uuid, $2::text)`,
        [input.userId, input.token],
      );

      const entryRow = entry.rows[0];
      if (entryRow === undefined) {
        return { status: "rejected", reason: { kind: "NotFound" } };
      }
      const hookCtx = { getBackendPid: () => getBackendPid(ctx.conn) };
      await opts?.testHooks?.afterEntry?.(hookCtx);

      // Statement 1 — Lock the invitation row (`FOR NO KEY UPDATE`) before evaluating guards
      // so concurrent accepts serialize cleanly and Statement 2 sees post-commit status!
      const lockRes = await ctx.bodyQuery<{ readonly locked: string }>(
        `/* pgcanon:op=w2.lock_invitation */
         SELECT 1::text AS locked
           FROM public.tenant_invitations
          WHERE tenant_id = $1::uuid
            AND id = $2::uuid
            FOR NO KEY UPDATE`,
        [entryRow.tenant_id, entryRow.invitation_id],
      );
      if (lockRes.rowCount !== 1) {
        return { status: "rejected", reason: { kind: "NotFound" } };
      }
      await opts?.testHooks?.afterAnchorLock?.(hookCtx);

      // Statement 2 — Evaluate state guards on fresh READ COMMITTED snapshot, update invitation,
      // insert membership, and emit sink outbox message (ZERO RETURNING on outbox_messages!).
      const res = await ctx.bodyQuery<AcceptEvalRow>(
        `/* pgcanon:op=w2.accept_invitation */
         WITH target_invitation AS (
           SELECT ti.tenant_id, ti.id, ti.role, ti.status, ti.expires_at, t.name AS tenant_name
             FROM public.tenant_invitations ti
             INNER JOIN public.tenants t ON t.id = ti.tenant_id
            WHERE ti.tenant_id = $1::uuid
              AND ti.id = $2::uuid
         ),
         existing_member AS (
           SELECT 1 AS present
             FROM public.tenant_members tm
            WHERE tm.tenant_id = $1::uuid
              AND tm.user_id = $3::uuid
         ),
         guard_eval AS (
           SELECT
             CASE
               WHEN NOT EXISTS (SELECT 1 FROM target_invitation) THEN 'not_found'
               WHEN (SELECT status FROM target_invitation) = 'accepted' THEN 'already_accepted'
               WHEN (SELECT status FROM target_invitation) = 'revoked' THEN 'revoked'
               WHEN (SELECT expires_at FROM target_invitation) <= pg_catalog.now() THEN 'expired'
               WHEN EXISTS (SELECT 1 FROM existing_member) THEN 'already_member'
               ELSE 'applied'
             END AS outcome,
             (SELECT tenant_name FROM target_invitation) AS tenant_name,
             (SELECT role FROM target_invitation) AS role
         ),
         accepted_invitation AS (
           UPDATE public.tenant_invitations ti
              SET status = 'accepted',
                  accepted_at = pg_catalog.now()
             FROM guard_eval g
            WHERE g.outcome = 'applied'
              AND ti.tenant_id = $1::uuid
              AND ti.id = $2::uuid
           RETURNING
             ti.tenant_id,
             ti.id,
             ti.role,
             app.canonical_instant(NEW.accepted_at) AS accepted_at
         ),
         inserted_member AS (
           INSERT INTO public.tenant_members (tenant_id, user_id, role)
           SELECT ai.tenant_id, $3::uuid, ai.role
             FROM accepted_invitation ai
           RETURNING tenant_id, user_id, role
         ),
         emit_outbox AS (
           INSERT INTO public.outbox_messages (tenant_id, topic, payload_json)
           SELECT
             im.tenant_id,
             'tenant.invitation.accepted'::text,
             pg_catalog.jsonb_build_object(
               'tenantId', im.tenant_id::text,
               'invitationId', $2::uuid::text,
               'userId', im.user_id::text,
               'role', im.role
             )
           FROM inserted_member im
         )
         SELECT
           g.outcome,
           g.tenant_name,
           g.role,
           ai.accepted_at
         FROM guard_eval g
         LEFT JOIN accepted_invitation ai ON true`,
        [entryRow.tenant_id, entryRow.invitation_id, input.userId],
      );

      await opts?.testHooks?.beforeCommit?.(hookCtx);

      const row = res.rows[0];
      if (row === undefined) {
        return { status: "rejected", reason: { kind: "NotFound" } };
      }

      switch (row.outcome) {
        case "not_found":
          return { status: "rejected", reason: { kind: "NotFound" } };
        case "already_accepted":
          return { status: "rejected", reason: { kind: "GuardFailed", guard: "alreadyAccepted" } };
        case "revoked":
          return { status: "rejected", reason: { kind: "GuardFailed", guard: "revoked" } };
        case "expired":
          return { status: "rejected", reason: { kind: "GuardFailed", guard: "expired" } };
        case "already_member":
          return { status: "rejected", reason: { kind: "GuardFailed", guard: "alreadyMember" } };
        case "applied":
          if (row.tenant_name === null || row.role === null || row.accepted_at === null) {
            throw new PgCanonInvariantError(
              "PGCANON_W2_EMPTY_RETURNING",
              "W2 applied branch returned incomplete accepted invitation fields",
            );
          }
          return {
            status: "applied",
            value: {
              tenantId: entryRow.tenant_id,
              tenantName: row.tenant_name,
              invitationId: entryRow.invitation_id,
              userId: input.userId,
              role: row.role,
              acceptedAt: row.accepted_at,
              preview: mode === "preview",
            },
          };
      }
    },
  );
}

export async function runW2PreviewAcceptInvitation(
  webDriver: PgDriver,
  input: { readonly userId: string; readonly token: string },
  opts?: OracleCallOptions,
): Promise<
  TransitionResult<AcceptedInvitationValue, InvitationAcceptGuard, InvitationAcceptConstraint> &
    WithMetrics
> {
  return await executeAcceptInvitation(webDriver, input, "preview", opts);
}

export async function runW2AcceptInvitation(
  webDriver: PgDriver,
  input: { readonly userId: string; readonly token: string },
  opts?: OracleCallOptions,
): Promise<
  TransitionResult<AcceptedInvitationValue, InvitationAcceptGuard, InvitationAcceptConstraint> &
    WithMetrics
> {
  return await executeAcceptInvitation(webDriver, input, "apply", opts);
}
