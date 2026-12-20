/**
 * Core invariant: Idiomatic TypeORM `W0–W6` write operations sharing the exact
 * same PostgreSQL 18 migrations/triggers, using `EntityManager` QueryBuilder
 * mutations where TypeORM supports them and dropping to `QueryRunner.query()`
 * for PG 18 locking (`FOR NO KEY UPDATE`, `FOR SHARE` sorted peer locks),
 * `unnest` bulk inserts, `SET CONSTRAINTS DEFERRED`, advisory idempotency
 * receipts, and zero-`RETURNING` `sink` inserts.
 */

import { createHash } from "node:crypto";
import {
  type AcceptedInvitationValue,
  type CreatedInvitationValue,
  type CreatedTenantValue,
  type CreditAvailability,
  type CreditConstraint,
  type CreditGuard,
  decideCreditAdjustment,
  decideEditDraftProposal,
  decideLedgerTransaction,
  type EditedProposalValue,
  type EditProposalConstraint,
  type EditProposalGuard,
  type InvitationAcceptConstraint,
  type InvitationAcceptGuard,
  type IssuedCreditAdjustmentValue,
  type LedgerLegInput,
  type LedgerScope,
  type MemberMutationAvailability,
  type MemberMutationConstraint,
  type MemberMutationGuard,
  type MemberRemovedValue,
  type MemberRoleChangedValue,
  mintUuidV7,
  type OracleCallOptions,
  type PostedLedgerTransactionValue,
  type PostLedgerConstraint,
  type PostLedgerGuard,
  type ProposalLinePatchInput,
  type ProposalStatus,
  type SealBatchConstraint,
  type SealBatchGuard,
  type SealedExportBatchValue,
  type TenantRole,
  type WebhookEventView,
  type WithMetrics,
} from "@pgcanon/example-anti-todo";
import {
  assertCanonicalPgInstant,
  CANONICAL_FINGERPRINT_VERSION,
  canonicalJsonStringify,
  type PgInstant,
  parsePgBigInt,
  type ReadResult,
  type TransitionResult,
} from "@pgcanon/kernel";
import type { DataSource } from "typeorm";
import {
  CreditAdjustmentEntity,
  ExportBatchEntity,
  LedgerTransactionEntity,
  OutboxMessageEntity,
  ProposalEntity,
  TenantEntity,
  TenantInvitationEntity,
  TenantMemberEntity,
  WebhookEventEntity,
} from "./entities.js";
import { type OrmTxContext, withOrmRead, withOrmWrite } from "./envelope.js";

function sha256Hex(v: string): string {
  return createHash("sha256").update(v).digest("hex");
}

async function lockAndLookupReceipt<TValue>(
  ctx: OrmTxContext,
  args: {
    readonly tenantId: string;
    readonly scopeKind: "tenant" | "system";
    readonly principalKey: string | null;
    readonly transitionName: string;
    readonly key: string;
    readonly canonicalInput: unknown;
    readonly fromWire: (raw: Record<string, unknown>) => TValue;
  },
): Promise<
  | { readonly kind: "miss"; readonly fingerprint: string }
  | { readonly kind: "conflict" }
  | { readonly kind: "replay"; readonly receiptId: string; readonly value: TValue }
> {
  const advisoryKey = `pgcanon:receipt:${args.tenantId}:${args.scopeKind}:${args.principalKey ?? "shared"}:${args.transitionName}:${args.key}`;
  await ctx.envelopeQuery(
    "SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended($1::text, 0))",
    [advisoryKey],
  );
  const fp = sha256Hex(canonicalJsonStringify(args.canonicalInput));
  const rows = await ctx.bodyQuery<{
    readonly id: string;
    readonly command_fingerprint: string;
    readonly outcome_json: string;
  }>(
    `SELECT id::text, command_fingerprint, outcome_json::text
       FROM public.command_receipts
      WHERE tenant_id = $1::uuid
        AND scope_kind = $2::text
        AND principal_key IS NOT DISTINCT FROM $3::text
        AND transition_name = $4::text
        AND idempotency_key = $5::text
      LIMIT 1`,
    [args.tenantId, args.scopeKind, args.principalKey, args.transitionName, args.key],
  );
  const existing = rows[0];
  if (existing === undefined) return { kind: "miss", fingerprint: fp };
  if (existing.command_fingerprint !== fp) return { kind: "conflict" };
  return {
    kind: "replay",
    receiptId: existing.id,
    value: args.fromWire(JSON.parse(existing.outcome_json) as Record<string, unknown>),
  };
}

async function insertReceipt(
  ctx: OrmTxContext,
  args: {
    readonly tenantId: string;
    readonly scopeKind: "tenant" | "system";
    readonly principalKey: string | null;
    readonly transitionName: string;
    readonly key: string;
    readonly fingerprint: string;
    readonly wireOutcome: Record<string, unknown>;
  },
): Promise<string> {
  const rows = await ctx.bodyQuery<{ readonly id: string }>(
    `INSERT INTO public.command_receipts (
       tenant_id, scope_kind, principal_key, transition_name, idempotency_key,
       fingerprint_version, outcome_schema_version, command_fingerprint, outcome_json
     ) VALUES ($1::uuid, $2::text, $3::text, $4::text, $5::text, $6::int, 1, $7::text, $8::jsonb)
     RETURNING id::text`,
    [
      args.tenantId,
      args.scopeKind,
      args.principalKey,
      args.transitionName,
      args.key,
      CANONICAL_FINGERPRINT_VERSION,
      args.fingerprint,
      JSON.stringify(args.wireOutcome),
    ],
  );
  return rows[0]?.id ?? "";
}

export async function ormIngestWebhook(
  workerDs: DataSource,
  input: {
    readonly actor: string;
    readonly provider: string;
    readonly eventId: string;
    readonly payload: Record<string, unknown>;
  },
): Promise<TransitionResult<WebhookEventView, never, "DuplicateWebhookEvent"> & WithMetrics> {
  if (input.provider.trim() === "" || input.eventId.trim() === "") {
    return {
      status: "rejected",
      reason: { kind: "InvalidInput", issues: [{ path: ["provider"], message: "required" }] },
      metrics: { envelopeRoundTrips: 0, bodyRoundTrips: 0 },
    };
  }
  return await withOrmWrite(
    workerDs,
    { constraintMap: { webhook_events_provider_event_unique: "DuplicateWebhookEvent" } },
    async (ctx) => {
      await ctx.envelopeQuery("SELECT * FROM app.enter_worker($1::text)", [input.actor]);
      ctx.countBodyQuery();
      const res = await ctx.manager
        .createQueryBuilder()
        .insert()
        .into(WebhookEventEntity)
        .values({
          id: mintUuidV7(),
          provider: input.provider,
          event_id: input.eventId,
          payload_json: input.payload,
        })
        .returning(
          "id::text AS id, provider, event_id, payload_json::text AS payload_json, app.canonical_instant(received_at) AS received_at",
        )
        .execute();
      const r = (res.raw as readonly Record<string, unknown>[])[0];
      if (r === undefined) return { status: "rejected", reason: { kind: "NotFound" } };
      return {
        status: "applied",
        value: {
          id: String(r["id"]),
          provider: String(r["provider"]),
          eventId: String(r["event_id"]),
          payload: JSON.parse(String(r["payload_json"])) as unknown,
          receivedAt: assertCanonicalPgInstant(String(r["received_at"]), "receivedAt"),
        },
      };
    },
  );
}

export async function ormMarkOutboxDelivered(
  workerDs: DataSource,
  input: { readonly actor: string; readonly tenantId: string; readonly messageId: string },
): Promise<TransitionResult<{ readonly deliveredAt: PgInstant }, never> & WithMetrics> {
  return await withOrmWrite(workerDs, {}, async (ctx) => {
    await ctx.envelopeQuery("SELECT * FROM app.enter_worker($1::text)", [input.actor]);
    ctx.countBodyQuery();
    const res = await ctx.manager
      .createQueryBuilder()
      .update(OutboxMessageEntity)
      .set({ status: "delivered", delivered_at: () => "pg_catalog.now()" })
      .where("tenant_id = :tenantId AND id = :id", {
        tenantId: input.tenantId,
        id: input.messageId,
      })
      .returning("app.canonical_instant(delivered_at) AS delivered_at")
      .execute();
    const r = (res.raw as readonly Record<string, unknown>[])[0];
    if (r === undefined) return { status: "rejected", reason: { kind: "NotFound" } };
    return {
      status: "applied",
      value: { deliveredAt: assertCanonicalPgInstant(String(r["delivered_at"]), "deliveredAt") },
    };
  });
}

export async function ormPruneWebhooks(
  workerDs: DataSource,
  input: { readonly batchLimit?: number },
): Promise<ReadResult<{ readonly deletedCount: number }> & WithMetrics> {
  return await withOrmRead(workerDs, { accessMode: "READ WRITE" }, async (ctx) => {
    await ctx.envelopeQuery("SELECT * FROM app.enter_worker('retention')");
    const rows = await ctx.bodyQuery<{ readonly deleted: string }>(
      "SELECT app.prune_webhook_events($1::int)::text AS deleted",
      [input.batchLimit ?? 1_000],
    );
    return { status: "ok", value: { deletedCount: Number.parseInt(rows[0]?.deleted ?? "0", 10) } };
  });
}

export async function ormW0CreateTenant(
  webDs: DataSource,
  input: { readonly userId: string; readonly name: string; readonly tenantId?: string },
): Promise<TransitionResult<CreatedTenantValue, never, "DuplicateTenantId"> & WithMetrics> {
  if (input.name.trim() === "") {
    return {
      status: "rejected",
      reason: { kind: "InvalidInput", issues: [{ path: ["name"], message: "non-empty" }] },
      metrics: { envelopeRoundTrips: 0, bodyRoundTrips: 0 },
    };
  }
  return await withOrmWrite(
    webDs,
    { constraintMap: { tenants_pkey: "DuplicateTenantId" } },
    async (ctx) => {
      await ctx.envelopeQuery("SELECT * FROM app.enter_user($1::uuid)", [input.userId]);
      const rows = await ctx.bodyQuery<{
        readonly tenant_id: string;
        readonly name: string;
        readonly owner_count: string;
        readonly created_at: string;
      }>(
        "SELECT tenant_id::text, name, owner_count::text, created_at FROM app.create_tenant($1::text, $2::uuid)",
        [input.name.trim(), input.tenantId ?? null],
      );
      const r = rows[0];
      if (r === undefined) return { status: "rejected", reason: { kind: "NotFound" } };
      return {
        status: "applied",
        value: {
          tenantId: r.tenant_id,
          name: r.name,
          ownerCount: Number.parseInt(r.owner_count, 10),
          createdAt: assertCanonicalPgInstant(r.created_at, "createdAt"),
        },
      };
    },
  );
}

export async function ormW1CanChangeRole(
  webDs: DataSource,
  input: {
    readonly tenantId: string;
    readonly actorUserId: string;
    readonly targetUserId: string;
    readonly newRole: TenantRole;
  },
): Promise<ReadResult<MemberMutationAvailability> & WithMetrics> {
  return await withOrmRead<MemberMutationAvailability>(webDs, {}, async (ctx) => {
    const entry = await ctx.envelopeQuery<{ readonly actor_role: string }>(
      "SELECT actor_role FROM app.enter_tenant_user($1::uuid, $2::uuid, NULL::text[])",
      [input.tenantId, input.actorUserId],
    );
    const role = entry[0]?.actor_role;
    if (role === undefined) return { status: "ok", value: { allowed: false, reason: "NotFound" } };
    if (role !== "owner") return { status: "ok", value: { allowed: false, reason: "Forbidden" } };

    ctx.countBodyQuery();
    const r = await ctx.manager
      .createQueryBuilder(TenantEntity, "t")
      .leftJoin("tenant_members", "tm", "tm.tenant_id = t.id AND tm.user_id = :targetUserId", {
        targetUserId: input.targetUserId,
      })
      .select(['t.owner_count AS "ownerCount"', 'tm.role AS "targetRole"'])
      .where("t.id = :tenantId", { tenantId: input.tenantId })
      .getRawOne<Record<string, unknown>>();
    if (r === undefined || r["targetRole"] === null || r["targetRole"] === undefined) {
      return { status: "ok", value: { allowed: false, reason: "NotFound" } };
    }
    const targetRole = String(r["targetRole"]) as TenantRole;
    if (targetRole === input.newRole) {
      return { status: "ok", value: { allowed: false, reason: "sameRole" } };
    }
    if (targetRole === "owner" && input.newRole !== "owner" && Number(r["ownerCount"]) - 1 < 1) {
      return { status: "ok", value: { allowed: false, reason: "lastOwner" } };
    }
    return { status: "ok", value: { allowed: true } };
  });
}

export async function ormW1ChangeRole(
  webDs: DataSource,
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
  return await withOrmWrite(
    webDs,
    { constraintMap: { tenants_last_owner: "LastOwnerViolation" } },
    async (ctx) => {
      await ctx.envelopeQuery(
        "SELECT * FROM app.enter_tenant_user($1::uuid, $2::uuid, ARRAY['owner']::text[])",
        [input.tenantId, input.actorUserId],
      );
      const hookCtx = { getBackendPid: ctx.getBackendPid };
      await opts?.testHooks?.afterEntry?.(hookCtx);

      const anchor = await ctx.bodyQuery<{ readonly owner_count: string }>(
        "SELECT owner_count::text FROM public.tenants WHERE id = $1::uuid FOR NO KEY UPDATE",
        [input.tenantId],
      );
      await opts?.testHooks?.afterAnchorLock?.(hookCtx);

      const actorRows = await ctx.bodyQuery<{ readonly role: string }>(
        "SELECT role FROM public.tenant_members WHERE tenant_id = $1::uuid AND user_id = $2::uuid",
        [input.tenantId, input.actorUserId],
      );
      if (actorRows[0]?.role !== "owner")
        return { status: "rejected", reason: { kind: "Forbidden" } };

      const targetRows = await ctx.bodyQuery<{ readonly role: TenantRole }>(
        "SELECT role FROM public.tenant_members WHERE tenant_id = $1::uuid AND user_id = $2::uuid FOR NO KEY UPDATE",
        [input.tenantId, input.targetUserId],
      );
      const prevRole = targetRows[0]?.role;
      if (prevRole === undefined) return { status: "rejected", reason: { kind: "NotFound" } };
      if (prevRole === input.newRole) {
        return { status: "rejected", reason: { kind: "GuardFailed", guard: "sameRole" } };
      }
      if (
        prevRole === "owner" &&
        input.newRole !== "owner" &&
        Number.parseInt(anchor[0]?.owner_count ?? "0", 10) - 1 < 1
      ) {
        return { status: "rejected", reason: { kind: "GuardFailed", guard: "lastOwner" } };
      }

      ctx.countBodyQuery();
      await ctx.manager
        .createQueryBuilder()
        .update(TenantMemberEntity)
        .set({ role: input.newRole })
        .where("tenant_id = :tenantId AND user_id = :userId", {
          tenantId: input.tenantId,
          userId: input.targetUserId,
        })
        .execute();
      await opts?.testHooks?.beforeCommit?.(hookCtx);

      return {
        status: "applied",
        value: {
          tenantId: input.tenantId,
          targetUserId: input.targetUserId,
          previousRole: prevRole,
          newRole: input.newRole,
        },
      };
    },
  );
}

export async function ormW1RemoveMember(
  webDs: DataSource,
  input: { readonly tenantId: string; readonly actorUserId: string; readonly targetUserId: string },
  opts?: OracleCallOptions,
): Promise<
  TransitionResult<MemberRemovedValue, MemberMutationGuard, MemberMutationConstraint> & WithMetrics
> {
  return await withOrmWrite(
    webDs,
    { constraintMap: { tenants_last_owner: "LastOwnerViolation" } },
    async (ctx) => {
      await ctx.envelopeQuery(
        "SELECT * FROM app.enter_tenant_user($1::uuid, $2::uuid, ARRAY['owner']::text[])",
        [input.tenantId, input.actorUserId],
      );
      const hookCtx = { getBackendPid: ctx.getBackendPid };
      await opts?.testHooks?.afterEntry?.(hookCtx);

      const anchor = await ctx.bodyQuery<{ readonly owner_count: string }>(
        "SELECT owner_count::text FROM public.tenants WHERE id = $1::uuid FOR NO KEY UPDATE",
        [input.tenantId],
      );
      await opts?.testHooks?.afterAnchorLock?.(hookCtx);

      const actorRows = await ctx.bodyQuery<{ readonly role: string }>(
        "SELECT role FROM public.tenant_members WHERE tenant_id = $1::uuid AND user_id = $2::uuid",
        [input.tenantId, input.actorUserId],
      );
      if (actorRows[0]?.role !== "owner")
        return { status: "rejected", reason: { kind: "Forbidden" } };

      const targetRows = await ctx.bodyQuery<{ readonly role: TenantRole }>(
        "SELECT role FROM public.tenant_members WHERE tenant_id = $1::uuid AND user_id = $2::uuid FOR UPDATE",
        [input.tenantId, input.targetUserId],
      );
      const prevRole = targetRows[0]?.role;
      if (prevRole === undefined) return { status: "rejected", reason: { kind: "NotFound" } };
      if (prevRole === "owner" && Number.parseInt(anchor[0]?.owner_count ?? "0", 10) - 1 < 1) {
        return { status: "rejected", reason: { kind: "GuardFailed", guard: "lastOwner" } };
      }

      ctx.countBodyQuery();
      await ctx.manager
        .createQueryBuilder()
        .delete()
        .from(TenantMemberEntity)
        .where("tenant_id = :tenantId AND user_id = :userId", {
          tenantId: input.tenantId,
          userId: input.targetUserId,
        })
        .execute();
      await opts?.testHooks?.beforeCommit?.(hookCtx);

      return {
        status: "applied",
        value: {
          tenantId: input.tenantId,
          targetUserId: input.targetUserId,
          previousRole: prevRole,
        },
      };
    },
  );
}

export async function ormW2CreateInvitation(
  webDs: DataSource,
  input: {
    readonly tenantId: string;
    readonly actorUserId: string;
    readonly email: string;
    readonly role: TenantRole;
    readonly token: string;
    readonly expiresAt: PgInstant;
  },
): Promise<TransitionResult<CreatedInvitationValue, never, "DuplicateToken"> & WithMetrics> {
  return await withOrmWrite(
    webDs,
    { constraintMap: { tenant_invitations_tenant_token_unique: "DuplicateToken" } },
    async (ctx) => {
      await ctx.envelopeQuery(
        "SELECT * FROM app.enter_tenant_user($1::uuid, $2::uuid, ARRAY['owner']::text[])",
        [input.tenantId, input.actorUserId],
      );
      const rows = await ctx.bodyQuery<{
        readonly id: string;
        readonly email: string;
        readonly role: TenantRole;
        readonly expires_at: string;
      }>(
        `INSERT INTO public.tenant_invitations (tenant_id, token_hash, email, role, expires_at, created_by)
         VALUES ($1::uuid, app.sha256_hex($2::text), $3::text, $4::text, $5::timestamptz, $6::uuid)
         RETURNING id::text, email, role, app.canonical_instant(expires_at) AS expires_at`,
        [
          input.tenantId,
          input.token,
          input.email.trim().toLowerCase(),
          input.role,
          input.expiresAt,
          input.actorUserId,
        ],
      );
      const r = rows[0];
      if (r === undefined) return { status: "rejected", reason: { kind: "NotFound" } };
      return {
        status: "applied",
        value: {
          tenantId: input.tenantId,
          invitationId: r.id,
          email: r.email,
          role: r.role,
          expiresAt: assertCanonicalPgInstant(r.expires_at, "expiresAt"),
        },
      };
    },
  );
}

async function ormW2RunAccept(
  webDs: DataSource,
  input: { readonly userId: string; readonly token: string },
  isPreview: boolean,
  opts?: OracleCallOptions,
): Promise<
  TransitionResult<AcceptedInvitationValue, InvitationAcceptGuard, InvitationAcceptConstraint> &
    WithMetrics
> {
  return await withOrmWrite(
    webDs,
    {
      rollbackOnly: isPreview,
      constraintMap: {
        tenant_members_pkey: "AlreadyMember",
        tenant_invitations_state_machine: "InvalidInvitationState",
      },
    },
    async (ctx) => {
      const entry = await ctx.envelopeQuery<{
        readonly tenant_id: string;
        readonly invitation_id: string;
      }>(
        "SELECT tenant_id::text, invitation_id::text FROM app.enter_invitation($1::uuid, $2::text)",
        [input.userId, input.token],
      );
      const e = entry[0];
      if (e === undefined) return { status: "rejected", reason: { kind: "NotFound" } };
      const hookCtx = { getBackendPid: ctx.getBackendPid };
      await opts?.testHooks?.afterEntry?.(hookCtx);

      const invRows = await ctx.bodyQuery<{
        readonly status: string;
        readonly role: TenantRole;
        readonly expired: boolean | string;
        readonly tenant_name: string;
      }>(
        `SELECT ti.status, ti.role, (ti.expires_at <= pg_catalog.now()) AS expired, t.name AS tenant_name
           FROM public.tenant_invitations ti
           JOIN public.tenants t ON t.id = ti.tenant_id
          WHERE ti.tenant_id = $1::uuid AND ti.id = $2::uuid
            FOR NO KEY UPDATE OF ti`,
        [e.tenant_id, e.invitation_id],
      );
      await opts?.testHooks?.afterAnchorLock?.(hookCtx);
      const inv = invRows[0];
      if (inv === undefined) return { status: "rejected", reason: { kind: "NotFound" } };
      if (inv.status === "accepted") {
        return { status: "rejected", reason: { kind: "GuardFailed", guard: "alreadyAccepted" } };
      }
      if (inv.status === "revoked") {
        return { status: "rejected", reason: { kind: "GuardFailed", guard: "revoked" } };
      }
      if (inv.expired === true || inv.expired === "true" || inv.expired === "t") {
        return { status: "rejected", reason: { kind: "GuardFailed", guard: "expired" } };
      }

      const mem = await ctx.bodyQuery<{ readonly present: string }>(
        "SELECT 1::text AS present FROM public.tenant_members WHERE tenant_id = $1::uuid AND user_id = $2::uuid",
        [e.tenant_id, input.userId],
      );
      if (mem.length > 0) {
        return { status: "rejected", reason: { kind: "GuardFailed", guard: "alreadyMember" } };
      }

      ctx.countBodyQuery();
      const upd = await ctx.manager
        .createQueryBuilder()
        .update(TenantInvitationEntity)
        .set({ status: "accepted", accepted_at: () => "pg_catalog.now()" })
        .where("tenant_id = :tenantId AND id = :id", { tenantId: e.tenant_id, id: e.invitation_id })
        .returning("app.canonical_instant(accepted_at) AS accepted_at")
        .execute();

      ctx.countBodyQuery();
      await ctx.manager
        .createQueryBuilder()
        .insert()
        .into(TenantMemberEntity)
        .values({ tenant_id: e.tenant_id, user_id: input.userId, role: inv.role })
        .returning([])
        .execute();

      // Sink table: TypeORM's default `insert()` emits `RETURNING` on Postgres unless disabled!
      await ctx.bodyQuery(
        `INSERT INTO public.outbox_messages (tenant_id, topic, payload_json)
         VALUES ($1::uuid, 'tenant.invitation.accepted'::text, $2::jsonb)`,
        [e.tenant_id, JSON.stringify({ tenantId: e.tenant_id, invitationId: e.invitation_id })],
      );
      await opts?.testHooks?.beforeCommit?.(hookCtx);

      const acceptedAt = String(
        (upd.raw as readonly Record<string, unknown>[])[0]?.["accepted_at"] ?? "",
      );
      return {
        status: "applied",
        value: {
          tenantId: e.tenant_id,
          tenantName: inv.tenant_name,
          invitationId: e.invitation_id,
          userId: input.userId,
          role: inv.role,
          acceptedAt: assertCanonicalPgInstant(acceptedAt, "acceptedAt"),
          preview: isPreview,
        },
      };
    },
  );
}

export const ormW2PreviewAccept = (
  webDs: DataSource,
  input: { readonly userId: string; readonly token: string },
  opts?: OracleCallOptions,
) => ormW2RunAccept(webDs, input, true, opts);

export const ormW2Accept = (
  webDs: DataSource,
  input: { readonly userId: string; readonly token: string },
  opts?: OracleCallOptions,
) => ormW2RunAccept(webDs, input, false, opts);

export async function ormW3PostLedger(
  dsMap: { readonly web: DataSource; readonly worker: DataSource },
  input: {
    readonly scope: LedgerScope;
    readonly description: string;
    readonly externalRef?: string | null;
    readonly reversesTxId?: string | null;
    readonly legs: readonly LedgerLegInput[];
    readonly idempotencyKey?: string;
    readonly idempotencyScope?: "principal" | "shared";
  },
  opts?: OracleCallOptions,
): Promise<
  TransitionResult<PostedLedgerTransactionValue, PostLedgerGuard, PostLedgerConstraint> &
    WithMetrics
> {
  if (input.description.trim() === "") {
    return {
      status: "rejected",
      reason: { kind: "InvalidInput", issues: [{ path: ["description"], message: "non-empty" }] },
      metrics: { envelopeRoundTrips: 0, bodyRoundTrips: 0 },
    };
  }
  const ds = input.scope.kind === "tenant" ? dsMap.web : dsMap.worker;
  return await withOrmWrite(
    ds,
    {
      ...(input.scope.kind === "system"
        ? {
            systemAudit: {
              tenantId: input.scope.tenantId,
              actor: input.scope.actor,
              reason: input.scope.reason,
            },
          }
        : {}),
      constraintMap: {
        ledger_transactions_tenant_external_ref_unique: "DuplicateExternalRef",
        ledger_transactions_tenant_reverses_unique: "AlreadyReversed",
        ledger_entries_account_currency_fk: "CurrencyMismatch",
        ledger_entries_archived_account: "AccountArchived",
        ledger_entries_zero_sum: "Unbalanced",
      },
    },
    async (ctx) => {
      const tenantId = input.scope.tenantId;
      if (input.scope.kind === "tenant") {
        await ctx.envelopeQuery(
          "SELECT * FROM app.enter_tenant_user($1::uuid, $2::uuid, ARRAY['owner','member']::text[])",
          [tenantId, input.scope.userId],
        );
      }
      const hookCtx = { getBackendPid: ctx.getBackendPid };
      await opts?.testHooks?.afterEntry?.(hookCtx);

      const principalKey =
        input.idempotencyScope === "shared"
          ? null
          : input.scope.kind === "tenant"
            ? `user:${input.scope.userId}`
            : `actor:${input.scope.actor}`;

      let receiptFp: string | undefined;
      if (input.idempotencyKey !== undefined) {
        const lookup = await lockAndLookupReceipt(ctx, {
          tenantId,
          scopeKind: input.scope.kind,
          principalKey,
          transitionName: "w3.post_ledger_transaction",
          key: input.idempotencyKey,
          canonicalInput: {
            description: input.description.trim(),
            externalRef: input.externalRef ?? null,
            reversesTxId: input.reversesTxId ?? null,
            legs: input.legs.map((l) => ({
              accountId: l.accountId,
              amountMinor: l.amountMinor,
              currency: l.currency,
            })),
          },
          fromWire: (w) => ({
            transactionId: String(w["transactionId"]),
            tenantId: String(w["tenantId"]),
            description: String(w["description"]),
            externalRef: (w["externalRef"] as string | null) ?? null,
            entryCount: Number(w["entryCount"]),
            totalDebitMinor: parsePgBigInt(String(w["totalDebitMinor"]), "totalDebitMinor"),
            createdAt: assertCanonicalPgInstant(String(w["createdAt"]), "createdAt"),
          }),
        });
        if (lookup.kind === "conflict") {
          return {
            status: "rejected",
            reason: { kind: "IdempotencyConflict", key: input.idempotencyKey },
          };
        }
        if (lookup.kind === "replay") {
          return { status: "replayed", receiptId: lookup.receiptId, value: lookup.value };
        }
        receiptFp = lookup.fingerprint;
      }

      const distinctIds = [...new Set(input.legs.map((l) => l.accountId))].sort();
      const lockedAccounts =
        distinctIds.length === 0
          ? []
          : await ctx.bodyQuery<{
              readonly id: string;
              readonly currency: string;
              readonly archived_at: string | null;
            }>(
              `SELECT id::text, currency,
                      CASE WHEN archived_at IS NULL THEN NULL ELSE app.canonical_instant(archived_at) END AS archived_at
                 FROM public.ledger_accounts
                WHERE tenant_id = $1::uuid AND id = ANY($2::uuid[])
                ORDER BY tenant_id ASC, id ASC
                  FOR SHARE`,
              [tenantId, distinctIds],
            );
      await opts?.testHooks?.afterAnchorLock?.(hookCtx);

      const decision = decideLedgerTransaction({
        accounts: lockedAccounts.map((a) => ({
          id: a.id,
          currency: a.currency,
          archivedAt:
            a.archived_at === null ? null : assertCanonicalPgInstant(a.archived_at, "archivedAt"),
        })),
        legs: input.legs,
        newId: mintUuidV7,
      });
      if (!decision.ok) {
        if (decision.guard === "accountNotFound")
          return { status: "rejected", reason: { kind: "NotFound" } };
        return {
          status: "rejected",
          reason: {
            kind: "GuardFailed",
            guard: decision.guard,
            ...(decision.detail !== undefined ? { detail: decision.detail } : {}),
          },
        };
      }

      ctx.countBodyQuery();
      const txIns = await ctx.manager
        .createQueryBuilder()
        .insert()
        .into(LedgerTransactionEntity)
        .values({
          tenant_id: tenantId,
          id: decision.transactionId,
          description: input.description.trim(),
          external_ref: input.externalRef ?? null,
          entry_count: decision.entries.length,
          reverses_tx_id: input.reversesTxId ?? null,
          recorded_by_user_id: input.scope.kind === "tenant" ? input.scope.userId : null,
          recorded_by_actor: input.scope.kind === "system" ? input.scope.actor : null,
        } as Record<string, unknown>)
        .returning("app.canonical_instant(created_at) AS created_at")
        .execute();

      await ctx.bodyQuery(
        `INSERT INTO public.ledger_entries (tenant_id, id, transaction_id, account_id, amount_minor, currency)
         SELECT $1::uuid, u.id, $2::uuid, u.account_id, u.amount_minor, u.currency
           FROM unnest($3::uuid[], $4::uuid[], $5::bigint[], $6::text[])
             AS u(id, account_id, amount_minor, currency)`,
        [
          tenantId,
          decision.transactionId,
          decision.entries.map((e) => e.id),
          decision.entries.map((e) => e.accountId),
          decision.entries.map((e) => e.amountMinor.toString()),
          decision.entries.map((e) => e.currency),
        ],
      );

      const createdAt = String(
        (txIns.raw as readonly Record<string, unknown>[])[0]?.["created_at"] ?? "",
      );
      const value: PostedLedgerTransactionValue = {
        transactionId: decision.transactionId,
        tenantId,
        description: input.description.trim(),
        externalRef: input.externalRef ?? null,
        entryCount: decision.entries.length,
        totalDebitMinor: decision.totalDebitMinor,
        createdAt: assertCanonicalPgInstant(createdAt, "createdAt"),
      };

      let receiptId: string | undefined;
      if (input.idempotencyKey !== undefined && receiptFp !== undefined) {
        receiptId = await insertReceipt(ctx, {
          tenantId,
          scopeKind: input.scope.kind,
          principalKey,
          transitionName: "w3.post_ledger_transaction",
          key: input.idempotencyKey,
          fingerprint: receiptFp,
          wireOutcome: { ...value, totalDebitMinor: value.totalDebitMinor.toString() },
        });
      }
      await opts?.testHooks?.beforeCommit?.(hookCtx);
      return { status: "applied", value, ...(receiptId !== undefined ? { receiptId } : {}) };
    },
  );
}

export async function ormW4CanIssueCredit(
  webDs: DataSource,
  input: { readonly tenantId: string; readonly userId: string; readonly proposalId: string },
): Promise<ReadResult<CreditAvailability> & WithMetrics> {
  return await withOrmRead<CreditAvailability>(webDs, {}, async (ctx) => {
    const entry = await ctx.envelopeQuery<{ readonly actor_role: string }>(
      "SELECT actor_role FROM app.enter_tenant_user($1::uuid, $2::uuid, NULL::text[])",
      [input.tenantId, input.userId],
    );
    const role = entry[0]?.actor_role;
    if (role !== "owner" && role !== "member") {
      return {
        status: "ok",
        value: { allowed: false, remainingCreditMinor: 0n, reason: "Forbidden" },
      };
    }
    ctx.countBodyQuery();
    const p = await ctx.manager
      .createQueryBuilder(ProposalEntity, "p")
      .select([
        'p.status AS "status"',
        'p.total_minor::text AS "totalMinor"',
        'p.credited_minor::text AS "creditedMinor"',
      ])
      .where("p.tenant_id = :tenantId AND p.id = :proposalId", {
        tenantId: input.tenantId,
        proposalId: input.proposalId,
      })
      .getRawOne<Record<string, unknown>>();
    if (p === undefined) {
      return {
        status: "ok",
        value: { allowed: false, remainingCreditMinor: 0n, reason: "NotFound" },
      };
    }
    const total = parsePgBigInt(String(p["totalMinor"]), "total");
    const credited = parsePgBigInt(String(p["creditedMinor"]), "credited");
    const remaining = total > credited ? total - credited : 0n;
    const status = String(p["status"]);
    if (status !== "draft" && status !== "sent") {
      return {
        status: "ok",
        value: { allowed: false, remainingCreditMinor: 0n, reason: "proposalNotCreditable" },
      };
    }
    if (remaining <= 0n) {
      return {
        status: "ok",
        value: { allowed: false, remainingCreditMinor: 0n, reason: "noRemainingCredit" },
      };
    }
    return { status: "ok", value: { allowed: true, remainingCreditMinor: remaining } };
  });
}

export async function ormW4IssueCredit(
  webDs: DataSource,
  input: {
    readonly tenantId: string;
    readonly userId: string;
    readonly proposalId: string;
    readonly amountMinor: bigint;
    readonly reason: string;
    readonly supersedesId?: string | null;
  },
  opts?: OracleCallOptions,
): Promise<
  TransitionResult<IssuedCreditAdjustmentValue, CreditGuard, CreditConstraint> & WithMetrics
> {
  if (input.amountMinor <= 0n || input.reason.trim() === "") {
    return {
      status: "rejected",
      reason: { kind: "InvalidInput", issues: [{ path: ["amountMinor"], message: "invalid" }] },
      metrics: { envelopeRoundTrips: 0, bodyRoundTrips: 0 },
    };
  }
  return await withOrmWrite(
    webDs,
    {
      constraintMap: {
        proposals_credited_le_total: "CreditExceedsTotal",
        credit_adjustments_tenant_supersedes_unique: "AlreadySuperseded",
        credit_adjustments_proposal_status: "ProposalNotCreditable",
      },
    },
    async (ctx) => {
      await ctx.envelopeQuery(
        "SELECT * FROM app.enter_tenant_user($1::uuid, $2::uuid, ARRAY['owner','member']::text[])",
        [input.tenantId, input.userId],
      );
      const hookCtx = { getBackendPid: ctx.getBackendPid };
      await opts?.testHooks?.afterEntry?.(hookCtx);

      const pRows = await ctx.bodyQuery<{
        readonly id: string;
        readonly status: ProposalStatus;
        readonly total_minor: string;
        readonly credited_minor: string;
      }>(
        "SELECT id::text, status, total_minor::text, credited_minor::text FROM public.proposals WHERE tenant_id = $1::uuid AND id = $2::uuid FOR NO KEY UPDATE",
        [input.tenantId, input.proposalId],
      );
      await opts?.testHooks?.afterAnchorLock?.(hookCtx);
      const p = pRows[0];
      if (p === undefined) return { status: "rejected", reason: { kind: "NotFound" } };

      let superseded: {
        readonly id: string;
        readonly amountMinor: bigint;
        readonly alreadySuperseded: boolean;
      } | null = null;
      if (input.supersedesId !== undefined && input.supersedesId !== null) {
        const sRows = await ctx.bodyQuery<{
          readonly id: string;
          readonly amount_minor: string;
          readonly already_superseded: boolean | string;
        }>(
          `SELECT ca.id::text, ca.amount_minor::text,
                  EXISTS (SELECT 1 FROM public.credit_adjustments n WHERE n.tenant_id = ca.tenant_id AND n.supersedes_id = ca.id) AS already_superseded
             FROM public.credit_adjustments ca
            WHERE ca.tenant_id = $1::uuid AND ca.proposal_id = $2::uuid AND ca.id = $3::uuid`,
          [input.tenantId, input.proposalId, input.supersedesId],
        );
        const s = sRows[0];
        if (s !== undefined) {
          superseded = {
            id: s.id,
            amountMinor: parsePgBigInt(s.amount_minor, "sup"),
            alreadySuperseded: s.already_superseded === true || s.already_superseded === "true",
          };
        }
      }

      const decision = decideCreditAdjustment({
        proposal: {
          id: p.id,
          status: p.status,
          totalMinor: parsePgBigInt(p.total_minor, "total"),
          creditedMinor: parsePgBigInt(p.credited_minor, "credited"),
        },
        amountMinor: input.amountMinor,
        supersedesId: input.supersedesId ?? null,
        superseded,
      });
      if (!decision.ok) {
        return {
          status: "rejected",
          reason: {
            kind: "GuardFailed",
            guard: decision.guard,
            ...(decision.detail !== undefined ? { detail: decision.detail } : {}),
          },
        };
      }

      ctx.countBodyQuery();
      const ins = await ctx.manager
        .createQueryBuilder()
        .insert()
        .into(CreditAdjustmentEntity)
        .values({
          tenant_id: input.tenantId,
          id: mintUuidV7(),
          proposal_id: input.proposalId,
          amount_minor: input.amountMinor.toString(),
          reason: input.reason.trim(),
          supersedes_id: input.supersedesId ?? null,
          created_by: input.userId,
        } as Record<string, unknown>)
        .returning("id::text AS id, app.canonical_instant(created_at) AS created_at")
        .execute();
      await opts?.testHooks?.beforeCommit?.(hookCtx);

      const raw = (ins.raw as readonly Record<string, unknown>[])[0] ?? {};
      return {
        status: "applied",
        value: {
          adjustmentId: String(raw["id"] ?? ""),
          tenantId: input.tenantId,
          proposalId: input.proposalId,
          amountMinor: input.amountMinor,
          creditedMinorAfter: decision.creditedMinorAfter,
          supersedesId: input.supersedesId ?? null,
          createdAt: assertCanonicalPgInstant(String(raw["created_at"] ?? ""), "createdAt"),
        },
      };
    },
  );
}

export async function ormW5SealExportBatch(
  webDs: DataSource,
  input: { readonly tenantId: string; readonly userId: string; readonly batchCode: string },
  opts?: OracleCallOptions,
): Promise<
  TransitionResult<SealedExportBatchValue, SealBatchGuard, SealBatchConstraint> & WithMetrics
> {
  return await withOrmWrite(
    webDs,
    {
      constraintMap: {
        export_batches_tenant_code_unique: "DuplicateBatchCode",
        export_batch_items_tenant_adjustment_unique: "AlreadyExported",
      },
    },
    async (ctx) => {
      await ctx.envelopeQuery(
        "SELECT * FROM app.enter_tenant_user($1::uuid, $2::uuid, ARRAY['owner','member']::text[])",
        [input.tenantId, input.userId],
      );
      const hookCtx = { getBackendPid: ctx.getBackendPid };
      await opts?.testHooks?.afterEntry?.(hookCtx);

      await ctx.bodyQuery(
        "SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended($1::text, 0))",
        [`pgcanon:export_seal:${input.tenantId}`],
      );
      await opts?.testHooks?.afterAnchorLock?.(hookCtx);

      const unbatched = await ctx.bodyQuery<{ readonly id: string; readonly amount_minor: string }>(
        `SELECT ca.id::text, ca.amount_minor::text
           FROM public.credit_adjustments ca
          WHERE ca.tenant_id = $1::uuid
            AND NOT EXISTS (
              SELECT 1 FROM public.export_batch_items ebi
               WHERE ebi.tenant_id = ca.tenant_id AND ebi.credit_adjustment_id = ca.id
            )
          ORDER BY ca.created_at ASC, ca.id ASC`,
        [input.tenantId],
      );
      if (unbatched.length === 0) {
        return { status: "rejected", reason: { kind: "GuardFailed", guard: "nothingToSeal" } };
      }

      const ids = unbatched.map((r) => r.id);
      const total = unbatched.reduce((acc, r) => acc + parsePgBigInt(r.amount_minor, "amt"), 0n);

      ctx.countBodyQuery();
      const batchIns = await ctx.manager
        .createQueryBuilder()
        .insert()
        .into(ExportBatchEntity)
        .values({
          tenant_id: input.tenantId,
          id: mintUuidV7(),
          batch_code: input.batchCode.trim(),
          created_by: input.userId,
        })
        .returning("id::text AS id")
        .execute();
      const batchId = String((batchIns.raw as readonly Record<string, unknown>[])[0]?.["id"] ?? "");

      await ctx.bodyQuery(
        `INSERT INTO public.export_batch_items (tenant_id, export_batch_id, credit_adjustment_id)
         SELECT $1::uuid, $2::uuid, u.id FROM unnest($3::uuid[]) AS u(id)`,
        [input.tenantId, batchId, ids],
      );

      ctx.countBodyQuery();
      const sealed = await ctx.manager
        .createQueryBuilder()
        .update(ExportBatchEntity)
        .set({ sealed_at: () => "pg_catalog.now()" })
        .where("tenant_id = :tenantId AND id = :id", { tenantId: input.tenantId, id: batchId })
        .returning("app.canonical_instant(sealed_at) AS sealed_at")
        .execute();

      const batchCode = input.batchCode.trim();
      const sealedAt = assertCanonicalPgInstant(
        String((sealed.raw as readonly Record<string, unknown>[])[0]?.["sealed_at"] ?? ""),
        "sealedAt",
      );

      await ctx.bodyQuery(
        `INSERT INTO public.outbox_messages (tenant_id, topic, payload_json)
         VALUES ($1::uuid, 'export.batch.sealed'::text, $2::jsonb)`,
        [
          input.tenantId,
          JSON.stringify({
            tenantId: input.tenantId,
            batchId,
            batchCode,
            itemCount: ids.length,
            totalAmountMinor: total.toString(),
            sealedAt,
          }),
        ],
      );
      await opts?.testHooks?.beforeCommit?.(hookCtx);

      return {
        status: "applied",
        value: {
          batchId,
          tenantId: input.tenantId,
          batchCode,
          itemCount: ids.length,
          totalAmountMinor: total,
          sealedAt,
        },
      };
    },
  );
}

export async function ormW6EditDraftProposal(
  webDs: DataSource,
  input: {
    readonly tenantId: string;
    readonly userId: string;
    readonly proposalId: string;
    readonly expectedVersion: number;
    readonly customerCode?: string;
    readonly title?: string;
    readonly notes?: string | null;
    readonly lines?: readonly ProposalLinePatchInput[];
  },
  opts?: OracleCallOptions,
): Promise<
  TransitionResult<EditedProposalValue, EditProposalGuard, EditProposalConstraint> & WithMetrics
> {
  return await withOrmWrite(
    webDs,
    {
      constraintMap: {
        proposals_credited_le_total: "BelowCreditedAmount",
        proposals_frozen_after_draft: "ProposalFrozen",
        proposal_lines_parent_not_draft: "ProposalFrozen",
      },
    },
    async (ctx) => {
      await ctx.envelopeQuery(
        "SELECT * FROM app.enter_tenant_user($1::uuid, $2::uuid, ARRAY['owner','member']::text[])",
        [input.tenantId, input.userId],
      );
      const hookCtx = { getBackendPid: ctx.getBackendPid };
      await opts?.testHooks?.afterEntry?.(hookCtx);

      const pRows = await ctx.bodyQuery<{
        readonly id: string;
        readonly customer_code: string;
        readonly title: string;
        readonly notes: string | null;
        readonly status: ProposalStatus;
        readonly version: string;
        readonly total_minor: string;
        readonly credited_minor: string;
        readonly updated_at: string;
      }>(
        `SELECT id::text, customer_code, title, notes, status, version::text,
                total_minor::text, credited_minor::text, app.canonical_instant(updated_at) AS updated_at
           FROM public.proposals
          WHERE tenant_id = $1::uuid AND id = $2::uuid
            FOR NO KEY UPDATE`,
        [input.tenantId, input.proposalId],
      );
      await opts?.testHooks?.afterAnchorLock?.(hookCtx);
      const p = pRows[0];
      if (p === undefined) return { status: "rejected", reason: { kind: "NotFound" } };

      const lineIdRows = await ctx.bodyQuery<{ readonly id: string }>(
        "SELECT id::text FROM public.proposal_lines WHERE tenant_id = $1::uuid AND proposal_id = $2::uuid",
        [input.tenantId, input.proposalId],
      );
      const existingLineIds = lineIdRows.map((r) => r.id);

      const decision = decideEditDraftProposal({
        proposal: {
          id: p.id,
          customerCode: p.customer_code,
          title: p.title,
          notes: p.notes,
          status: p.status,
          version: Number.parseInt(p.version, 10),
          totalMinor: parsePgBigInt(p.total_minor, "total"),
          creditedMinor: parsePgBigInt(p.credited_minor, "credited"),
          existingLineIds,
        },
        expectedVersion: input.expectedVersion,
        ...(input.customerCode !== undefined ? { customerCode: input.customerCode } : {}),
        ...(input.title !== undefined ? { title: input.title } : {}),
        ...(input.notes !== undefined ? { notes: input.notes } : {}),
        ...(input.lines !== undefined ? { lines: input.lines } : {}),
      });
      if (decision.kind === "stale") {
        return {
          status: "rejected",
          reason: { kind: "StaleVersion", expected: decision.expected, current: decision.current },
        };
      }
      if (decision.kind === "invalid") {
        return { status: "rejected", reason: { kind: "InvalidInput", issues: decision.issues } };
      }
      if (decision.kind === "guard") {
        return { status: "rejected", reason: { kind: "GuardFailed", guard: decision.guard } };
      }
      if (decision.isEmptyPatch) {
        return {
          status: "applied",
          value: {
            proposalId: p.id,
            tenantId: input.tenantId,
            customerCode: decision.customerCode,
            title: decision.title,
            notes: decision.notes,
            version: decision.nextVersion,
            totalMinor: decision.totalMinor,
            creditedMinor: parsePgBigInt(p.credited_minor, "credited"),
            lineCount: existingLineIds.length,
            updatedAt: assertCanonicalPgInstant(p.updated_at, "updatedAt"),
          },
        };
      }

      if (decision.linesToReconcile !== null) {
        const lines = decision.linesToReconcile;
        await ctx.bodyQuery("SET CONSTRAINTS public.proposal_lines_position_unique DEFERRED");
        const keepIds = lines.map((l) => l.id).filter((id): id is string => id !== null);
        await ctx.bodyQuery(
          "DELETE FROM public.proposal_lines WHERE tenant_id = $1::uuid AND proposal_id = $2::uuid AND NOT (id = ANY($3::uuid[]))",
          [input.tenantId, input.proposalId, keepIds],
        );
        const toUpd = lines.filter((l): l is typeof l & { readonly id: string } => l.id !== null);
        if (toUpd.length > 0) {
          await ctx.bodyQuery(
            `UPDATE public.proposal_lines target
                SET position = src.position, description = src.description,
                    qty_fixed4 = src.qty_fixed4, unit_price_minor = src.unit_price_minor,
                    line_total_minor = src.line_total_minor, internal_cost_minor = src.internal_cost_minor,
                    margin_notes = src.margin_notes
               FROM unnest($3::uuid[], $4::int[], $5::text[], $6::bigint[], $7::bigint[], $8::bigint[], $9::bigint[], $10::text[])
                 AS src(id, position, description, qty_fixed4, unit_price_minor, line_total_minor, internal_cost_minor, margin_notes)
              WHERE target.tenant_id = $1::uuid AND target.proposal_id = $2::uuid AND target.id = src.id`,
            [
              input.tenantId,
              input.proposalId,
              toUpd.map((l) => l.id),
              toUpd.map((l) => l.position),
              toUpd.map((l) => l.description),
              toUpd.map((l) => l.qtyFixed4.toString()),
              toUpd.map((l) => l.unitPriceMinor.toString()),
              toUpd.map((l) => l.lineTotalMinor.toString()),
              toUpd.map((l) =>
                l.internalCostMinor === null ? null : l.internalCostMinor.toString(),
              ),
              toUpd.map((l) => l.marginNotes),
            ],
          );
        }
        const toIns = lines.filter((l) => l.id === null);
        if (toIns.length > 0) {
          await ctx.bodyQuery(
            `INSERT INTO public.proposal_lines (
               tenant_id, proposal_id, position, description, qty_fixed4,
               unit_price_minor, line_total_minor, internal_cost_minor, margin_notes
             ) SELECT $1::uuid, $2::uuid, src.position, src.description, src.qty_fixed4,
                      src.unit_price_minor, src.line_total_minor, src.internal_cost_minor, src.margin_notes
                 FROM unnest($3::int[], $4::text[], $5::bigint[], $6::bigint[], $7::bigint[], $8::bigint[], $9::text[])
                   AS src(position, description, qty_fixed4, unit_price_minor, line_total_minor, internal_cost_minor, margin_notes)`,
            [
              input.tenantId,
              input.proposalId,
              toIns.map((l) => l.position),
              toIns.map((l) => l.description),
              toIns.map((l) => l.qtyFixed4.toString()),
              toIns.map((l) => l.unitPriceMinor.toString()),
              toIns.map((l) => l.lineTotalMinor.toString()),
              toIns.map((l) =>
                l.internalCostMinor === null ? null : l.internalCostMinor.toString(),
              ),
              toIns.map((l) => l.marginNotes),
            ],
          );
        }
        await ctx.bodyQuery("SET CONSTRAINTS public.proposal_lines_position_unique IMMEDIATE");
      }

      ctx.countBodyQuery();
      const upd = await ctx.manager
        .createQueryBuilder()
        .update(ProposalEntity)
        .set({
          customer_code: decision.customerCode,
          title: decision.title,
          notes: decision.notes,
          total_minor: decision.totalMinor.toString(),
          version: decision.nextVersion,
          updated_at: () => "pg_catalog.now()",
        })
        .where("tenant_id = :tenantId AND id = :id AND version = :version", {
          tenantId: input.tenantId,
          id: input.proposalId,
          version: input.expectedVersion,
        })
        .returning("app.canonical_instant(updated_at) AS updated_at")
        .execute();
      await opts?.testHooks?.beforeCommit?.(hookCtx);

      const updatedAt = String(
        (upd.raw as readonly Record<string, unknown>[])[0]?.["updated_at"] ?? p.updated_at,
      );
      return {
        status: "applied",
        value: {
          proposalId: p.id,
          tenantId: input.tenantId,
          customerCode: decision.customerCode,
          title: decision.title,
          notes: decision.notes,
          version: decision.nextVersion,
          totalMinor: decision.totalMinor,
          creditedMinor: parsePgBigInt(p.credited_minor, "credited"),
          lineCount:
            decision.linesToReconcile === null
              ? existingLineIds.length
              : decision.linesToReconcile.length,
          updatedAt: assertCanonicalPgInstant(updatedAt, "updatedAt"),
        },
      };
    },
  );
}
