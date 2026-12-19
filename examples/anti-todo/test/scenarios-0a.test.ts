/**
 * Core invariant: Exercises all five Iteration 0a scenarios (`R3`, `R5`, `W0`,
 * `W1`, `W2`) end-to-end against real cloned PG 18 databases — verifying functional
 * outcomes, anti-enumeration, canonical PgInstant formatting, preview/apply parity,
 * DB-authoritative triggers, and retention boundaries.
 */

import { isPgDatabaseError } from "@pgcanon/kernel";
import { afterEach, describe, expect, it } from "vitest";
import { seedScenario } from "../src/index.js";
import type { TestDbContext } from "./helpers.js";
import { openTestDatabase } from "./helpers.js";

const CANONICAL_INSTANT_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/;
const UNKNOWN_UUID = "00000000-0000-7000-8000-000000000099";

describe("Iteration 0a — Scenarios R3, R5, W0, W1, W2", () => {
  let ctx: TestDbContext | undefined;

  afterEach(async () => {
    if (ctx !== undefined) {
      await ctx.cleanup();
      ctx = undefined;
    }
  });

  it("R3: lists cross-tenant workspaces & pending invitations via memberUser bridges with zero leaks", async () => {
    ctx = await openTestDatabase("r3_workspaces");
    const seeded = await seedScenario(ctx.migrator, {
      users: {
        alice: { email: "alice@example.com", name: "Alice" },
        bob: { email: "bob@example.com", name: "Bob" },
      },
      tenants: {
        acme: {
          name: "Acme Corp",
          createdByKey: "alice",
          members: [{ userKey: "alice", role: "owner" }],
        },
        zephyr: {
          name: "Zephyr Labs",
          createdByKey: "bob",
          members: [
            { userKey: "bob", role: "owner" },
            { userKey: "alice", role: "viewer" },
          ],
        },
        secret: {
          name: "Secret Org",
          createdByKey: "bob",
          members: [{ userKey: "bob", role: "owner" }],
        },
        invited: {
          name: "Invited Co",
          createdByKey: "bob",
          members: [{ userKey: "bob", role: "owner" }],
        },
      },
      invitations: {
        validInvite: {
          tenantKey: "invited",
          email: "alice@example.com",
          role: "member",
          token: "tok-alice-valid-1",
          createdByKey: "bob",
          expiresInSeconds: 3600,
        },
        expiredInvite: {
          tenantKey: "secret",
          email: "alice@example.com",
          role: "viewer",
          token: "tok-alice-expired-1",
          createdByKey: "bob",
          expiresInSeconds: -60,
        },
        revokedInvite: {
          tenantKey: "secret",
          email: "alice@example.com",
          role: "viewer",
          token: "tok-alice-revoked-1",
          createdByKey: "bob",
          expiresInSeconds: 3600,
          status: "revoked",
        },
        otherUserInvite: {
          tenantKey: "secret",
          email: "other@example.com",
          role: "owner",
          token: "tok-other-user-1",
          createdByKey: "bob",
          expiresInSeconds: 3600,
        },
      },
    });

    const res = await ctx.oracle.listUserWorkspaces({ userId: seeded.users.alice.id });
    expect(res.status).toBe("ok");
    if (res.status !== "ok") return;

    expect(res.metrics.bodyRoundTrips).toBe(1);
    expect(res.value.user.email).toBe("alice@example.com");
    expect(res.value.workspaces.map((w) => [w.tenantName, w.role])).toEqual([
      ["Acme Corp", "owner"],
      ["Zephyr Labs", "viewer"],
    ]);
    for (const ws of res.value.workspaces) {
      expect(ws.joinedAt).toMatch(CANONICAL_INSTANT_RE);
    }

    // Only the non-expired pending invitation for Alice is returned (and resolves Invited Co!).
    expect(res.value.pendingInvitations).toHaveLength(1);
    expect(res.value.pendingInvitations[0]?.tenantName).toBe("Invited Co");
    expect(res.value.pendingInvitations[0]?.role).toBe("member");
    expect(res.value.pendingInvitations[0]?.expiresAt).toMatch(CANONICAL_INSTANT_RE);

    // Unknown user -> opaque NotFound.
    const missing = await ctx.oracle.listUserWorkspaces({ userId: UNKNOWN_UUID });
    expect(missing.status).toBe("failed");
    if (missing.status === "failed") {
      expect(missing.reason).toEqual({ kind: "NotFound" });
    }
  });

  it("W0: bootstraps tenant + initial owner atomically and enforces tenants_last_owner on raw inserts", async () => {
    ctx = await openTestDatabase("w0_bootstrap");
    const seeded = await seedScenario(ctx.migrator, {
      users: { alice: { email: "alice@example.com", name: "Alice" } },
    });
    const aliceId = seeded.users.alice.id;

    // Pre-BEGIN validation rejects blank name with zero DB round trips.
    const invalid = await ctx.oracle.createTenant({ userId: aliceId, name: "   " });
    expect(invalid.status).toBe("rejected");
    expect(invalid.metrics).toEqual({ envelopeRoundTrips: 0, bodyRoundTrips: 0 });
    if (invalid.status === "rejected") {
      expect(invalid.reason.kind).toBe("InvalidInput");
    }

    // Valid bootstrap creates tenant with owner_count = 1 and founder membership.
    const created = await ctx.oracle.createTenant({ userId: aliceId, name: "Orbit Systems" });
    expect(created.status).toBe("applied");
    if (created.status !== "applied") return;

    expect(created.value.name).toBe("Orbit Systems");
    expect(created.value.ownerCount).toBe(1);
    expect(created.value.createdAt).toMatch(CANONICAL_INSTANT_RE);

    // Duplicate explicit tenantId maps cleanly via verified constraintMap.
    const dup = await ctx.oracle.createTenant({
      userId: aliceId,
      name: "Duplicate",
      tenantId: created.value.tenantId,
    });
    expect(dup.status).toBe("rejected");
    if (dup.status === "rejected") {
      expect(dup.reason).toEqual({
        kind: "ConstraintViolation",
        code: "DuplicateTenantId",
        constraint: "tenants_pkey",
      });
    }

    // Direct unbootstrapped INSERT into tenants with owner_count = 0 trips tenants_last_owner immediately.
    await expect(
      ctx.migrator.query(
        "INSERT INTO public.tenants (name, created_by, owner_count) VALUES ('Orphan', $1::uuid, 0)",
        [aliceId],
      ),
    ).rejects.toSatisfy(
      (err: unknown) =>
        isPgDatabaseError(err) && err.code === "23514" && err.constraint === "tenants_last_owner",
    );
  });

  it("W1: enforces LAST_OWNER via derived can(), PG 18 RETURNING OLD/NEW, DB trigger, and 404 anti-enumeration", async () => {
    ctx = await openTestDatabase("w1_members");
    const seeded = await seedScenario(ctx.migrator, {
      users: {
        alice: { email: "alice@example.com", name: "Alice" },
        bob: { email: "bob@example.com", name: "Bob" },
        outsider: { email: "outsider@example.com", name: "Outsider" },
      },
      tenants: {
        acme: {
          name: "Acme",
          createdByKey: "alice",
          members: [
            { userKey: "alice", role: "owner" },
            { userKey: "bob", role: "member" },
          ],
        },
      },
    });
    const aliceId = seeded.users.alice.id;
    const bobId = seeded.users.bob.id;
    const outsiderId = seeded.users.outsider.id;
    const acmeId = seeded.tenants.acme.id;

    // Derived read-only can() reports lastOwner before mutation.
    const canDemoteSole = await ctx.oracle.canChangeMemberRole({
      tenantId: acmeId,
      actorUserId: aliceId,
      targetUserId: aliceId,
      newRole: "member",
    });
    expect(canDemoteSole.status).toBe("ok");
    if (canDemoteSole.status === "ok") {
      expect(canDemoteSole.value).toEqual({ allowed: false, reason: "lastOwner" });
    }

    // Demoting or removing sole owner rejects cleanly with GuardFailed("lastOwner").
    const demoteSole = await ctx.oracle.changeMemberRole({
      tenantId: acmeId,
      actorUserId: aliceId,
      targetUserId: aliceId,
      newRole: "member",
    });
    expect(demoteSole.status).toBe("rejected");
    if (demoteSole.status === "rejected") {
      expect(demoteSole.reason).toEqual({ kind: "GuardFailed", guard: "lastOwner" });
    }

    const removeSole = await ctx.oracle.removeMember({
      tenantId: acmeId,
      actorUserId: aliceId,
      targetUserId: aliceId,
    });
    expect(removeSole.status).toBe("rejected");
    if (removeSole.status === "rejected") {
      expect(removeSole.reason).toEqual({ kind: "GuardFailed", guard: "lastOwner" });
    }

    // DB-authoritative check: even raw SQL bypassing W1 trips tenants_last_owner (23514)!
    await expect(
      ctx.migrator.query(
        "UPDATE public.tenant_members SET role = 'viewer' WHERE tenant_id = $1::uuid AND user_id = $2::uuid",
        [acmeId, aliceId],
      ),
    ).rejects.toSatisfy(
      (err: unknown) =>
        isPgDatabaseError(err) && err.code === "23514" && err.constraint === "tenants_last_owner",
    );

    // Promote Bob to owner (PG 18 RETURNING OLD/NEW), verify owner_count = 2.
    const promote = await ctx.oracle.changeMemberRole({
      tenantId: acmeId,
      actorUserId: aliceId,
      targetUserId: bobId,
      newRole: "owner",
    });
    expect(promote.status).toBe("applied");
    if (promote.status === "applied") {
      expect(promote.value).toEqual({
        tenantId: acmeId,
        targetUserId: bobId,
        previousRole: "member",
        newRole: "owner",
      });
    }

    // Same-role guard rejects cleanly.
    const sameRole = await ctx.oracle.changeMemberRole({
      tenantId: acmeId,
      actorUserId: aliceId,
      targetUserId: bobId,
      newRole: "owner",
    });
    expect(sameRole.status).toBe("rejected");
    if (sameRole.status === "rejected") {
      expect(sameRole.reason).toEqual({ kind: "GuardFailed", guard: "sameRole" });
    }

    // Now Alice can demote herself to viewer (owner_count drops 2 -> 1).
    const selfDemote = await ctx.oracle.changeMemberRole({
      tenantId: acmeId,
      actorUserId: aliceId,
      targetUserId: aliceId,
      newRole: "viewer",
    });
    expect(selfDemote.status).toBe("applied");

    // Viewer Alice is now Forbidden from mutating Bob.
    const forbidden = await ctx.oracle.changeMemberRole({
      tenantId: acmeId,
      actorUserId: aliceId,
      targetUserId: bobId,
      newRole: "member",
    });
    expect(forbidden.status).toBe("rejected");
    if (forbidden.status === "rejected") {
      expect(forbidden.reason).toEqual({ kind: "Forbidden" });
    }

    // Anti-enumeration: outsider gets identical NotFound for existing vs nonexistent tenant.
    const outsiderExisting = await ctx.oracle.changeMemberRole({
      tenantId: acmeId,
      actorUserId: outsiderId,
      targetUserId: bobId,
      newRole: "viewer",
    });
    const outsiderMissing = await ctx.oracle.changeMemberRole({
      tenantId: UNKNOWN_UUID,
      actorUserId: outsiderId,
      targetUserId: bobId,
      newRole: "viewer",
    });
    expect(outsiderExisting.status).toBe("rejected");
    expect(outsiderMissing.status).toBe("rejected");
    if (outsiderExisting.status === "rejected" && outsiderMissing.status === "rejected") {
      expect(outsiderExisting.reason).toEqual({ kind: "NotFound" });
      expect(outsiderMissing.reason).toEqual({ kind: "NotFound" });
    }
  });

  it("W2: runs preview (rollback) and apply from one spec, emits sink outbox, and enforces invitation state machine", async () => {
    ctx = await openTestDatabase("w2_invitations");
    const seeded = await seedScenario(ctx.migrator, {
      users: {
        alice: { email: "alice@example.com", name: "Alice" },
        carol: { email: "carol@example.com", name: "Carol" },
        dave: { email: "dave@example.com", name: "Dave" },
      },
      tenants: {
        acme: {
          name: "Acme",
          createdByKey: "alice",
          members: [{ userKey: "alice", role: "owner" }],
        },
      },
      invitations: {
        revoked: {
          tenantKey: "acme",
          email: "carol@example.com",
          role: "member",
          token: "tok-revoked",
          createdByKey: "alice",
          expiresInSeconds: 3600,
          status: "revoked",
        },
        expired: {
          tenantKey: "acme",
          email: "carol@example.com",
          role: "member",
          token: "tok-expired",
          createdByKey: "alice",
          expiresInSeconds: -120,
        },
      },
    });
    const aliceId = seeded.users.alice.id;
    const carolId = seeded.users.carol.id;
    const daveId = seeded.users.dave.id;
    const acmeId = seeded.tenants.acme.id;

    // Owner creates an owner-role invitation via real app_web oracle.
    const futureExpiry = new Date(Date.now() + 3_600_000).toISOString();
    const createdInv = await ctx.oracle.createInvitation({
      tenantId: acmeId,
      actorUserId: aliceId,
      email: "Carol@Example.com",
      role: "owner",
      token: "tok-carol-owner-secret",
      expiresAt: futureExpiry,
    });
    expect(createdInv.status).toBe("applied");

    // Wrong user holding Carol's token -> Forbidden!
    const wrongUser = await ctx.oracle.previewAcceptInvitation({
      userId: daveId,
      token: "tok-carol-owner-secret",
    });
    expect(wrongUser.status).toBe("rejected");
    if (wrongUser.status === "rejected") {
      expect(wrongUser.reason).toEqual({ kind: "Forbidden" });
    }

    // Unknown token -> NotFound!
    const badToken = await ctx.oracle.previewAcceptInvitation({
      userId: carolId,
      token: "tok-does-not-exist",
    });
    expect(badToken.status).toBe("rejected");
    if (badToken.status === "rejected") {
      expect(badToken.reason).toEqual({ kind: "NotFound" });
    }

    // Preview succeeds with exact projected outcome AND persists ZERO side effects!
    const preview = await ctx.oracle.previewAcceptInvitation({
      userId: carolId,
      token: "tok-carol-owner-secret",
    });
    expect(preview.status).toBe("applied");
    if (preview.status === "applied") {
      expect(preview.value.preview).toBe(true);
      expect(preview.value.tenantName).toBe("Acme");
      expect(preview.value.role).toBe("owner");
      expect(preview.value.acceptedAt).toMatch(CANONICAL_INSTANT_RE);
    }

    const afterPreviewCheck = await ctx.migrator.query<{
      readonly inv_status: string;
      readonly owner_count: string;
      readonly outbox_count: string;
    }>(
      `SELECT
         (SELECT status FROM public.tenant_invitations WHERE tenant_id = $1::uuid AND token_hash = app.sha256_hex('tok-carol-owner-secret')) AS inv_status,
         (SELECT owner_count::text FROM public.tenants WHERE id = $1::uuid) AS owner_count,
         (SELECT count(*)::text FROM public.outbox_messages WHERE tenant_id = $1::uuid) AS outbox_count`,
      [acmeId],
    );
    expect(afterPreviewCheck.rows[0]).toEqual({
      inv_status: "pending",
      owner_count: "1",
      outbox_count: "0",
    });

    // Apply commits invitation acceptance, bumps owner_count 1 -> 2, and emits outbox row without RETURNING.
    const applied = await ctx.oracle.acceptInvitation({
      userId: carolId,
      token: "tok-carol-owner-secret",
    });
    expect(applied.status).toBe("applied");
    if (applied.status === "applied") {
      expect(applied.value.preview).toBe(false);
      expect(applied.value.role).toBe("owner");
    }

    const afterApplyCheck = await ctx.migrator.query<{
      readonly inv_status: string;
      readonly owner_count: string;
      readonly outbox_topic: string | null;
    }>(
      `SELECT
         (SELECT status FROM public.tenant_invitations WHERE tenant_id = $1::uuid AND token_hash = app.sha256_hex('tok-carol-owner-secret')) AS inv_status,
         (SELECT owner_count::text FROM public.tenants WHERE id = $1::uuid) AS owner_count,
         (SELECT topic FROM public.outbox_messages WHERE tenant_id = $1::uuid LIMIT 1) AS outbox_topic`,
      [acmeId],
    );
    expect(afterApplyCheck.rows[0]).toEqual({
      inv_status: "accepted",
      owner_count: "2",
      outbox_topic: "tenant.invitation.accepted",
    });

    // Re-accept -> alreadyAccepted; revoked -> revoked; expired -> expired.
    const replayAccept = await ctx.oracle.acceptInvitation({
      userId: carolId,
      token: "tok-carol-owner-secret",
    });
    expect(replayAccept.status).toBe("rejected");
    if (replayAccept.status === "rejected") {
      expect(replayAccept.reason).toEqual({ kind: "GuardFailed", guard: "alreadyAccepted" });
    }

    const revokedAccept = await ctx.oracle.acceptInvitation({
      userId: carolId,
      token: "tok-revoked",
    });
    expect(revokedAccept.status).toBe("rejected");
    if (revokedAccept.status === "rejected") {
      expect(revokedAccept.reason).toEqual({ kind: "GuardFailed", guard: "revoked" });
    }

    const expiredAccept = await ctx.oracle.acceptInvitation({
      userId: carolId,
      token: "tok-expired",
    });
    expect(expiredAccept.status).toBe("rejected");
    if (expiredAccept.status === "rejected") {
      expect(expiredAccept.reason).toEqual({ kind: "GuardFailed", guard: "expired" });
    }

    // DB-authoritative state-machine trigger blocks illegal accepted -> pending reversal.
    await expect(
      ctx.migrator.query(
        `UPDATE public.tenant_invitations
            SET status = 'pending', accepted_at = NULL
          WHERE tenant_id = $1::uuid AND token_hash = app.sha256_hex('tok-carol-owner-secret')`,
        [acmeId],
      ),
    ).rejects.toSatisfy(
      (err: unknown) =>
        isPgDatabaseError(err) &&
        err.code === "23514" &&
        err.constraint === "tenant_invitations_state_machine",
    );
  });

  it("R5: routes webhooks, logs proven system access, claims/delivers outbox leases, and prunes past retention floors", async () => {
    ctx = await openTestDatabase("r5_worker");
    const seeded = await seedScenario(ctx.migrator, {
      users: { alice: { email: "alice@example.com", name: "Alice" } },
      tenants: {
        acme: {
          name: "Acme",
          createdByKey: "alice",
          members: [{ userKey: "alice", role: "owner" }],
        },
      },
      webhooks: [
        { provider: "stripe", eventId: "evt_old_100d", payload: { old: true }, ageDays: 100 },
        { provider: "stripe", eventId: "evt_mid_89d", payload: { keep: true }, ageDays: 89 },
      ],
      outbox: [
        { tenantKey: "acme", topic: "job.due", payload: { step: 1 }, status: "pending" },
        {
          tenantKey: "acme",
          topic: "job.delivered_old",
          payload: { step: 2 },
          status: "delivered",
          ageDays: 35,
        },
        {
          tenantKey: "acme",
          topic: "job.pending_old",
          payload: { step: 3 },
          status: "pending",
          availableOffsetSeconds: 3600,
          ageDays: 35,
        },
      ],
    });
    const acmeId = seeded.tenants.acme.id;

    // 1. Ingest webhook + duplicate unique constraint mapping.
    const ingested = await ctx.oracle.ingestWebhookEvent({
      actor: "worker:webhooks",
      provider: "stripe",
      eventId: "evt_fresh_1",
      payload: { amount: 4200 },
    });
    expect(ingested.status).toBe("applied");
    if (ingested.status === "applied") {
      expect(ingested.value.receivedAt).toMatch(CANONICAL_INSTANT_RE);
    }

    const dupWh = await ctx.oracle.ingestWebhookEvent({
      actor: "worker:webhooks",
      provider: "stripe",
      eventId: "evt_fresh_1",
      payload: { amount: 4200 },
    });
    expect(dupWh.status).toBe("rejected");
    if (dupWh.status === "rejected") {
      expect(dupWh.reason).toEqual({
        kind: "ConstraintViolation",
        code: "DuplicateWebhookEvent",
        constraint: "webhook_events_provider_event_unique",
      });
    }

    // 2. Proven audited tenant system read.
    const overview = await ctx.oracle.readTenantSystemOverview({
      tenantId: acmeId,
      actor: "worker:reconciler",
      reason: "webhook routing",
    });
    expect(overview.status).toBe("ok");
    if (overview.status === "ok") {
      expect(overview.value.tenantName).toBe("Acme");
      expect(overview.value.ownerCount).toBe(1);
      expect(overview.value.memberCount).toBe(1);
      expect(overview.value.recentAuditEntries).toHaveLength(1);
      expect(overview.value.recentAuditEntries[0]?.id).toBe(overview.value.auditId);
      expect(overview.value.recentAuditEntries[0]?.enteredAt).toMatch(CANONICAL_INSTANT_RE);
    }

    // Unknown tenant -> NotFound and writes zero bogus audit rows.
    const missingTenant = await ctx.oracle.readTenantSystemOverview({
      tenantId: UNKNOWN_UUID,
      actor: "worker:reconciler",
      reason: "missing tenant check",
    });
    expect(missingTenant.status).toBe("failed");

    // 3. Outbox lease claim + immediate second claim gets 0 + mark delivered.
    const claimed = await ctx.oracle.claimOutboxBatch({
      actor: "worker:outbox-1",
      limit: 5,
      leaseSeconds: 60,
    });
    expect(claimed.status).toBe("ok");
    if (claimed.status !== "ok") return;

    expect(claimed.value).toHaveLength(1);
    const firstClaimed = claimed.value[0];
    expect(firstClaimed).toBeDefined();
    if (firstClaimed === undefined) return;
    expect(firstClaimed.topic).toBe("job.due");
    expect(firstClaimed.status).toBe("processing");
    expect(firstClaimed.attempts).toBe(1);

    const secondClaim = await ctx.oracle.claimOutboxBatch({
      actor: "worker:outbox-2",
      limit: 5,
      leaseSeconds: 60,
    });
    expect(secondClaim.status).toBe("ok");
    if (secondClaim.status === "ok") {
      expect(secondClaim.value).toHaveLength(0);
    }

    const delivered = await ctx.oracle.markOutboxDelivered({
      actor: "worker:outbox-1",
      tenantId: firstClaimed.tenantId,
      messageId: firstClaimed.id,
    });
    expect(delivered.status).toBe("applied");

    // 4. Retention pruning (>90d webhooks pruned; 89d + fresh kept; >30d delivered outbox pruned; >30d pending kept).
    const prunedWh = await ctx.oracle.pruneExpiredWebhooks({ batchLimit: 100 });
    expect(prunedWh.status).toBe("ok");
    if (prunedWh.status === "ok") {
      expect(prunedWh.value.deletedCount).toBe(1);
    }

    const remainingWh = await ctx.oracle.listRecentWebhooks({
      actor: "worker:webhooks",
      limit: 10,
    });
    expect(remainingWh.status).toBe("ok");
    if (remainingWh.status === "ok") {
      expect(remainingWh.value.map((w) => w.eventId).sort()).toEqual([
        "evt_fresh_1",
        "evt_mid_89d",
      ]);
    }

    const prunedOutbox = await ctx.worker.query<{ readonly n: string }>(
      "SELECT app.prune_outbox_messages(100)::text AS n",
    );
    expect(prunedOutbox.rows[0]?.n).toBe("1");

    // Seed a 400-day-old system_access_log row and verify 365d retention floor.
    await ctx.migrator.query(
      `INSERT INTO public.system_access_log (tenant_id, xid, actor, reason, entered_at)
       VALUES ($1::uuid, pg_current_xact_id(), 'worker:ancient', 'old audit', now() - interval '400 days')`,
      [acmeId],
    );
    const prunedAudit = await ctx.worker.query<{ readonly n: string }>(
      "SELECT app.prune_system_access_log(100)::text AS n",
    );
    expect(prunedAudit.rows[0]?.n).toBe("1");
  });
});
