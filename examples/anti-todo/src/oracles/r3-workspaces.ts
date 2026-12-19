/**
 * Core invariant: R3 executes as `app_web` under `asUser` (`READ COMMITTED READ ONLY`)
 * in a single `LATERAL` + `json_agg` body query, exercising `memberUser` RLS bridges
 * across `users`, `tenant_members`, `tenants`, and `tenant_invitations` with zero
 * `22P02` empty-GUC crashes, zero `42P17` recursion, and zero directory leaks.
 */

import type { PgDriver, ReadResult } from "@pgcanon/kernel";
import type {
  PendingInvitationItem,
  TenantRole,
  UserWorkspaceItem,
  UserWorkspacesView,
  WithMetrics,
} from "../port.js";
import { runReadTx } from "./envelope.js";

interface R3RawRow {
  readonly user_id: string;
  readonly user_email: string;
  readonly user_name: string;
  readonly workspaces_json: string;
  readonly pending_invitations_json: string;
}

interface RawWorkspaceJson {
  readonly tenantId: string;
  readonly tenantName: string;
  readonly role: TenantRole;
  readonly joinedAt: string;
}

interface RawInvitationJson {
  readonly invitationId: string;
  readonly tenantId: string;
  readonly tenantName: string;
  readonly role: TenantRole;
  readonly expiresAt: string;
}

export async function runR3ListUserWorkspaces(
  webDriver: PgDriver,
  input: { readonly userId: string },
): Promise<ReadResult<UserWorkspacesView> & WithMetrics> {
  return await runReadTx(
    webDriver,
    { operation: "r3.list_user_workspaces", accessMode: "READ ONLY" },
    async (ctx) => {
      await ctx.envelopeQuery(
        "/* pgcanon:op=r3.enter_user */ SELECT * FROM app.enter_user($1::uuid)",
        [input.userId],
      );

      const res = await ctx.bodyQuery<R3RawRow>(
        `/* pgcanon:op=r3.list_user_workspaces */
         SELECT
           u.id::text AS user_id,
           u.email AS user_email,
           u.name AS user_name,
           ws.workspaces_json::text AS workspaces_json,
           inv.pending_invitations_json::text AS pending_invitations_json
         FROM public.users u
         LEFT JOIN LATERAL (
           SELECT coalesce(
             pg_catalog.json_agg(
               pg_catalog.json_build_object(
                 'tenantId', tm.tenant_id::text,
                 'tenantName', t.name,
                 'role', tm.role,
                 'joinedAt', app.canonical_instant(tm.created_at)
               )
               ORDER BY t.name COLLATE "C" ASC, tm.tenant_id ASC
             ),
             '[]'::json
           ) AS workspaces_json
           FROM public.tenant_members tm
           INNER JOIN public.tenants t ON t.id = tm.tenant_id
           WHERE tm.user_id = u.id
         ) ws ON true
         LEFT JOIN LATERAL (
           SELECT coalesce(
             pg_catalog.json_agg(
               pg_catalog.json_build_object(
                 'invitationId', ti.id::text,
                 'tenantId', ti.tenant_id::text,
                 'tenantName', t.name,
                 'role', ti.role,
                 'expiresAt', app.canonical_instant(ti.expires_at)
               )
               ORDER BY ti.expires_at ASC, ti.id ASC
             ),
             '[]'::json
           ) AS pending_invitations_json
           FROM public.tenant_invitations ti
           INNER JOIN public.tenants t ON t.id = ti.tenant_id
           WHERE ti.email = u.email
             AND ti.status = 'pending'
             AND ti.expires_at > pg_catalog.now()
         ) inv ON true
         WHERE u.id = $1::uuid
         LIMIT 1`,
        [input.userId],
      );

      const row = res.rows[0];
      if (row === undefined) {
        return { status: "failed", reason: { kind: "NotFound" } };
      }

      const workspaces: readonly UserWorkspaceItem[] = (
        JSON.parse(row.workspaces_json) as readonly RawWorkspaceJson[]
      ).map((item) => ({
        tenantId: item.tenantId,
        tenantName: item.tenantName,
        role: item.role,
        joinedAt: item.joinedAt,
      }));

      const pendingInvitations: readonly PendingInvitationItem[] = (
        JSON.parse(row.pending_invitations_json) as readonly RawInvitationJson[]
      ).map((item) => ({
        invitationId: item.invitationId,
        tenantId: item.tenantId,
        tenantName: item.tenantName,
        role: item.role,
        expiresAt: item.expiresAt,
      }));

      return {
        status: "ok",
        value: {
          user: {
            id: row.user_id,
            email: row.user_email,
            name: row.user_name,
          },
          workspaces,
          pendingInvitations,
        },
      };
    },
  );
}
