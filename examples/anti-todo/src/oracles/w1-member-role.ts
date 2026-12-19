/**
 * Core invariant: W1 pre-locks the `tenants` anchor (`FOR NO KEY UPDATE`) as Statement 1
 * so Statement 2 runs on a fresh `READ COMMITTED` snapshot — re-checking the actor's
 * live role (defeating the 3-owner stale-role race), preventing anchor lock inversion
 * against the `invariant_owner` counter trigger, and preserving `owner_count >= 1`.
 */

import type { PgDriver, ReadResult, TransitionResult } from "@pgcanon/kernel";
import { PgCanonInvariantError } from "@pgcanon/kernel";
import { getBackendPid } from "@pgcanon/kernel/testing";
import type {
  MemberMutationAvailability,
  MemberMutationConstraint,
  MemberMutationGuard,
  MemberRemovedValue,
  MemberRoleChangedValue,
  OracleCallOptions,
  TenantRole,
  WithMetrics,
} from "../port.js";
import { runReadTx, runWriteTx } from "./envelope.js";

interface ChangeRoleEvalRow {
  readonly outcome: "forbidden" | "not_found" | "same_role" | "last_owner" | "applied";
  readonly previous_role: TenantRole | null;
  readonly new_role: TenantRole | null;
}

interface RemoveMemberEvalRow {
  readonly outcome: "forbidden" | "not_found" | "last_owner" | "applied";
  readonly previous_role: TenantRole | null;
}

/**
 * Derived read-only `can` predicate (no locks, `READ COMMITTED READ ONLY`):
 * evaluates live role + `tenants.owner_count - 1 >= 1` directly from the anchor counter.
 */
export async function runW1CanChangeMemberRole(
  webDriver: PgDriver,
  input: {
    readonly tenantId: string;
    readonly actorUserId: string;
    readonly targetUserId: string;
    readonly newRole: TenantRole;
  },
): Promise<ReadResult<MemberMutationAvailability> & WithMetrics> {
  return await runReadTx<MemberMutationAvailability>(
    webDriver,
    { operation: "w1.can_change_member_role", accessMode: "READ ONLY" },
    async (ctx) => {
      await ctx.envelopeQuery(
        `/* pgcanon:op=w1.enter_tenant_user */
         SELECT * FROM app.enter_tenant_user($1::uuid, $2::uuid, NULL::text[])`,
        [input.tenantId, input.actorUserId],
      );

      const res = await ctx.bodyQuery<{
        readonly actor_role: TenantRole | null;
        readonly target_role: TenantRole | null;
        readonly owner_count: string;
      }>(
        `/* pgcanon:op=w1.can_change_member_role */
         SELECT
           actor_row.role AS actor_role,
           target_row.role AS target_role,
           t.owner_count::text AS owner_count
         FROM public.tenants t
         LEFT JOIN public.tenant_members actor_row
           ON actor_row.tenant_id = t.id AND actor_row.user_id = $2::uuid
         LEFT JOIN public.tenant_members target_row
           ON target_row.tenant_id = t.id AND target_row.user_id = $3::uuid
         WHERE t.id = $1::uuid`,
        [input.tenantId, input.actorUserId, input.targetUserId],
      );

      const row = res.rows[0];
      if (row === undefined) {
        return { status: "ok", value: { allowed: false, reason: "NotFound" } };
      }
      if (row.actor_role !== "owner") {
        return { status: "ok", value: { allowed: false, reason: "Forbidden" } };
      }
      if (row.target_role === null) {
        return { status: "ok", value: { allowed: false, reason: "NotFound" } };
      }
      if (row.target_role === input.newRole) {
        return { status: "ok", value: { allowed: false, reason: "sameRole" } };
      }
      const ownerCount = Number.parseInt(row.owner_count, 10);
      if (row.target_role === "owner" && input.newRole !== "owner" && ownerCount - 1 < 1) {
        return { status: "ok", value: { allowed: false, reason: "lastOwner" } };
      }
      return { status: "ok", value: { allowed: true } };
    },
  );
}

export async function runW1ChangeMemberRole(
  webDriver: PgDriver,
  input: {
    readonly tenantId: string;
    readonly actorUserId: string;
    readonly targetUserId: string;
    readonly newRole: TenantRole;
  },
  opts?: OracleCallOptions,
): Promise<
  TransitionResult<MemberRoleChangedValue, MemberMutationGuard, MemberMutationConstraint> &
    WithMetrics
> {
  return await runWriteTx(
    webDriver,
    {
      operation: "w1.change_member_role",
      accessMode: "READ WRITE",
      constraintMap: {
        tenants_last_owner: "LastOwnerViolation",
      },
    },
    async (ctx) => {
      await ctx.envelopeQuery(
        `/* pgcanon:op=w1.enter_tenant_user */
         SELECT * FROM app.enter_tenant_user($1::uuid, $2::uuid, ARRAY['owner']::text[])`,
        [input.tenantId, input.actorUserId],
      );
      const hookCtx = { getBackendPid: () => getBackendPid(ctx.conn) };
      await opts?.testHooks?.afterEntry?.(hookCtx);

      // Statement 1 — Mandatory counter-anchor pre-lock (`scopeLock` asserts exactly 1 row).
      const anchorLock = await ctx.bodyQuery<{ readonly locked: string }>(
        `/* pgcanon:op=w1.anchor_prelock */
         SELECT 1::text AS locked
           FROM public.tenants
          WHERE id = $1::uuid
            FOR NO KEY UPDATE`,
        [input.tenantId],
      );
      if (anchorLock.rowCount !== 1) {
        throw new PgCanonInvariantError(
          "PGCANON_ANCHOR_LOCK_CARDINALITY",
          `Expected exactly 1 locked tenant anchor row for ${input.tenantId}, got ${String(anchorLock.rowCount)}`,
        );
      }
      await opts?.testHooks?.afterAnchorLock?.(hookCtx);

      // Statement 2 — Fresh READ COMMITTED snapshot: re-verify live actor role + target + owner_count,
      // and update using PG 18 RETURNING OLD/NEW.
      const res = await ctx.bodyQuery<ChangeRoleEvalRow>(
        `/* pgcanon:op=w1.change_member_role */
         WITH tenant_anchor AS (
           SELECT id, owner_count
             FROM public.tenants
            WHERE id = $1::uuid
         ),
         actor_row AS (
           SELECT role
             FROM public.tenant_members
            WHERE tenant_id = $1::uuid
              AND user_id = $2::uuid
         ),
         target_member AS (
           SELECT tenant_id, user_id, role
             FROM public.tenant_members
            WHERE tenant_id = $1::uuid
              AND user_id = $3::uuid
              FOR NO KEY UPDATE
         ),
         guard_eval AS (
           SELECT
             CASE
               WHEN (SELECT role FROM actor_row) IS DISTINCT FROM 'owner' THEN 'forbidden'
               WHEN NOT EXISTS (SELECT 1 FROM target_member) THEN 'not_found'
               WHEN (SELECT role FROM target_member) = $4::text THEN 'same_role'
               WHEN (SELECT role FROM target_member) = 'owner'
                    AND $4::text <> 'owner'
                    AND (SELECT owner_count FROM tenant_anchor) - 1 < 1 THEN 'last_owner'
               ELSE 'applied'
             END AS outcome
         ),
         updated_member AS (
           UPDATE public.tenant_members tm
              SET role = $4::text
             FROM guard_eval g
            WHERE g.outcome = 'applied'
              AND tm.tenant_id = $1::uuid
              AND tm.user_id = $3::uuid
           RETURNING OLD.role AS previous_role, NEW.role AS new_role
         )
         SELECT
           g.outcome,
           u.previous_role,
           u.new_role
         FROM guard_eval g
         LEFT JOIN updated_member u ON true`,
        [input.tenantId, input.actorUserId, input.targetUserId, input.newRole],
      );

      await opts?.testHooks?.beforeCommit?.(hookCtx);

      const row = res.rows[0];
      if (row === undefined) {
        return { status: "rejected", reason: { kind: "NotFound" } };
      }

      switch (row.outcome) {
        case "forbidden":
          return { status: "rejected", reason: { kind: "Forbidden" } };
        case "not_found":
          return { status: "rejected", reason: { kind: "NotFound" } };
        case "same_role":
          return { status: "rejected", reason: { kind: "GuardFailed", guard: "sameRole" } };
        case "last_owner":
          return { status: "rejected", reason: { kind: "GuardFailed", guard: "lastOwner" } };
        case "applied":
          if (row.previous_role === null || row.new_role === null) {
            throw new PgCanonInvariantError(
              "PGCANON_W1_EMPTY_RETURNING",
              "W1 applied branch returned empty OLD/NEW role",
            );
          }
          return {
            status: "applied",
            value: {
              tenantId: input.tenantId,
              targetUserId: input.targetUserId,
              previousRole: row.previous_role,
              newRole: row.new_role,
            },
          };
      }
    },
  );
}

export async function runW1RemoveMember(
  webDriver: PgDriver,
  input: {
    readonly tenantId: string;
    readonly actorUserId: string;
    readonly targetUserId: string;
  },
  opts?: OracleCallOptions,
): Promise<
  TransitionResult<MemberRemovedValue, MemberMutationGuard, MemberMutationConstraint> & WithMetrics
> {
  return await runWriteTx(
    webDriver,
    {
      operation: "w1.remove_member",
      accessMode: "READ WRITE",
      constraintMap: {
        tenants_last_owner: "LastOwnerViolation",
      },
    },
    async (ctx) => {
      await ctx.envelopeQuery(
        `/* pgcanon:op=w1.enter_tenant_user */
         SELECT * FROM app.enter_tenant_user($1::uuid, $2::uuid, ARRAY['owner']::text[])`,
        [input.tenantId, input.actorUserId],
      );
      const hookCtx = { getBackendPid: () => getBackendPid(ctx.conn) };
      await opts?.testHooks?.afterEntry?.(hookCtx);

      // Statement 1 — Mandatory counter-anchor pre-lock (`scopeLock` asserts exactly 1 row).
      const anchorLock = await ctx.bodyQuery<{ readonly locked: string }>(
        `/* pgcanon:op=w1.anchor_prelock */
         SELECT 1::text AS locked
           FROM public.tenants
          WHERE id = $1::uuid
            FOR NO KEY UPDATE`,
        [input.tenantId],
      );
      if (anchorLock.rowCount !== 1) {
        throw new PgCanonInvariantError(
          "PGCANON_ANCHOR_LOCK_CARDINALITY",
          `Expected exactly 1 locked tenant anchor row for ${input.tenantId}, got ${String(anchorLock.rowCount)}`,
        );
      }
      await opts?.testHooks?.afterAnchorLock?.(hookCtx);

      // Statement 2 — Fresh READ COMMITTED snapshot with FOR UPDATE on target delete row.
      const res = await ctx.bodyQuery<RemoveMemberEvalRow>(
        `/* pgcanon:op=w1.remove_member */
         WITH tenant_anchor AS (
           SELECT id, owner_count
             FROM public.tenants
            WHERE id = $1::uuid
         ),
         actor_row AS (
           SELECT role
             FROM public.tenant_members
            WHERE tenant_id = $1::uuid
              AND user_id = $2::uuid
         ),
         target_member AS (
           SELECT tenant_id, user_id, role
             FROM public.tenant_members
            WHERE tenant_id = $1::uuid
              AND user_id = $3::uuid
              FOR UPDATE
         ),
         guard_eval AS (
           SELECT
             CASE
               WHEN (SELECT role FROM actor_row) IS DISTINCT FROM 'owner' THEN 'forbidden'
               WHEN NOT EXISTS (SELECT 1 FROM target_member) THEN 'not_found'
               WHEN (SELECT role FROM target_member) = 'owner'
                    AND (SELECT owner_count FROM tenant_anchor) - 1 < 1 THEN 'last_owner'
               ELSE 'applied'
             END AS outcome
         ),
         deleted_member AS (
           DELETE FROM public.tenant_members tm
            USING guard_eval g
            WHERE g.outcome = 'applied'
              AND tm.tenant_id = $1::uuid
              AND tm.user_id = $3::uuid
           RETURNING OLD.role AS previous_role
         )
         SELECT
           g.outcome,
           d.previous_role
         FROM guard_eval g
         LEFT JOIN deleted_member d ON true`,
        [input.tenantId, input.actorUserId, input.targetUserId],
      );

      await opts?.testHooks?.beforeCommit?.(hookCtx);

      const row = res.rows[0];
      if (row === undefined) {
        return { status: "rejected", reason: { kind: "NotFound" } };
      }

      switch (row.outcome) {
        case "forbidden":
          return { status: "rejected", reason: { kind: "Forbidden" } };
        case "not_found":
          return { status: "rejected", reason: { kind: "NotFound" } };
        case "last_owner":
          return { status: "rejected", reason: { kind: "GuardFailed", guard: "lastOwner" } };
        case "applied":
          if (row.previous_role === null) {
            throw new PgCanonInvariantError(
              "PGCANON_W1_EMPTY_DELETE",
              "W1 remove applied branch returned null previous_role",
            );
          }
          return {
            status: "applied",
            value: {
              tenantId: input.tenantId,
              targetUserId: input.targetUserId,
              previousRole: row.previous_role,
            },
          };
      }
    },
  );
}
