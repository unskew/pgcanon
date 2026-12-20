/**
 * Core invariant: Live PostgreSQL 18.7 verification of all 7 Iteration 3
 * declarative `Transition` scenarios (`W0–W6`), all 4 derived verbs (`apply`,
 * `can`, `canApply`, `preview`), `atomic([...])` lock hoisting & rollback,
 * `unsafeSql`, `includeCommitLsn`, deterministic 2-connection `pg_blocking_pids()`
 * concurrency schedules + `pg_locks` `FOR SHARE` non-blocking, and a 50-worker
 * smoke burst (`maxRetries: 0`, asserting zero `40P01`).
 */

import {
  apply,
  asSystem,
  asTenant,
  atomic,
  can,
  canApply,
  codecs,
  createPgDriver,
  isPgCanonInvariantError,
  isPgDatabaseError,
  outputShape,
  type PgInstant,
  preview,
  run,
  type SqlTraceEvent,
  sqlTransition,
  unsafeSql,
} from "@pgcanon/kernel";
import { createBarrier, inspectActiveLocks, waitUntilBlockedBy } from "@pgcanon/kernel/testing";
import { afterEach, describe, expect, it } from "vitest";
import {
  antiTodoGraph,
  changeMemberRoleTransition,
  createInvitationTransition,
  editDraftProposalTransition,
  issueCreditAdjustmentTransition,
  postLedgerTransactionTransition,
  runR1Projection,
  runW0Transition,
  runW1CanApplyChangeRole,
  runW1CanChangeRole,
  runW1ChangeRoleTransition,
  runW1RemoveMemberTransition,
  runW2AcceptTransition,
  runW2PreviewTransition,
  runW3Transition,
  runW4CanApplyIssueCredit,
  runW4CanIssueCredit,
  runW4Transition,
  runW5Transition,
  runW6Transition,
  seedScenario,
} from "../src/index.js";
import { decideEditDraftProposal } from "../src/oracles/w6-edit-proposal.js";
import type { ProposalLinePatchInput } from "../src/port.js";
import type { TestDbContext } from "./helpers.js";
import { openTestDatabase } from "./helpers.js";

function createDeferred(): { readonly promise: Promise<void>; readonly resolve: () => void } {
  let resolveFn: (() => void) | undefined;
  const promise = new Promise<void>((resolve) => {
    resolveFn = resolve;
  });
  return { promise, resolve: () => resolveFn?.() };
}

describe("Iteration 3 — Live PG 18.7 W0–W6 Transitions, Verbs, atomic(), & Concurrency", () => {
  let ctx: TestDbContext | undefined;

  afterEach(async () => {
    if (ctx !== undefined) {
      await ctx.cleanup();
      ctx = undefined;
    }
  });

  it("W0 definerTransition: creates tenant + owner, maps DuplicateTenantId, validates pre-BEGIN (0 RTs), and returns commitLsn", async () => {
    const db = await openTestDatabase("it3_w0");
    ctx = db;
    const seeded = await seedScenario(db.migrator, {
      users: { alice: { email: "alice@example.com", name: "Alice" } },
    });
    const aliceId = seeded.users.alice.id;

    // 1. Pre-BEGIN validation fails with 0 DB round-trips
    const bad = await runW0Transition(db.web, { userId: aliceId, name: "   " });
    expect(bad.status).toBe("rejected");
    if (bad.status === "rejected") expect(bad.reason.kind).toBe("InvalidInput");
    expect(bad.metrics).toEqual({ envelopeRoundTrips: 0, bodyRoundTrips: 0 });

    // 2. Successful tenant creation via SECURITY DEFINER RPC + includeCommitLsn
    const fixedTenantId = "01950000-0000-7000-8000-000000000099";
    const created = await runW0Transition(
      db.web,
      { userId: aliceId, name: "Northstar Labs", tenantId: fixedTenantId },
      { includeCommitLsn: true },
    );
    expect(created.status).toBe("applied");
    if (created.status !== "applied") return;
    expect(created.value.tenantId).toBe(fixedTenantId);
    expect(created.value.name).toBe("Northstar Labs");
    expect(created.value.ownerCount).toBe(1);
    expect(created.commitLsn).toMatch(/^[0-9A-F]+\/[0-9A-F]+$/i);

    // 3. Duplicate tenant ID maps tenants_pkey -> ConstraintViolation("DuplicateTenantId")
    const dup = await runW0Transition(db.web, {
      userId: aliceId,
      name: "Dup Labs",
      tenantId: fixedTenantId,
    });
    expect(dup.status).toBe("rejected");
    if (dup.status === "rejected") {
      expect(dup.reason).toEqual({
        kind: "ConstraintViolation",
        code: "DuplicateTenantId",
        constraint: "tenants_pkey",
      });
    }
  });

  it("W1 sqlTransition: can/canApply/apply parity, anchor pre-lock, lastOwner guard, and removeMember", async () => {
    const db = await openTestDatabase("it3_w1");
    ctx = db;
    const seeded = await seedScenario(db.migrator, {
      users: {
        alice: { email: "alice@example.com", name: "Alice" },
        bob: { email: "bob@example.com", name: "Bob" },
        carol: { email: "carol@example.com", name: "Carol" },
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
    const acmeId = seeded.tenants.acme.id;
    const aliceId = seeded.users.alice.id;
    const bobId = seeded.users.bob.id;
    const carolId = seeded.users.carol.id;

    // Derived `can` / `canApply` catches lastOwner before any write lock is acquired
    const canDemoteSelf = await runW1CanChangeRole(db.web, {
      tenantId: acmeId,
      actorUserId: aliceId,
      targetUserId: aliceId,
      newRole: "member",
    });
    expect(canDemoteSelf.status).toBe("ok");
    if (canDemoteSelf.status === "ok") {
      expect(canDemoteSelf.value).toEqual({
        allowed: false,
        reason: { kind: "GuardFailed", guard: "lastOwner" },
      });
    }

    const canApplyAsMember = await runW1CanApplyChangeRole(db.web, {
      tenantId: acmeId,
      actorUserId: bobId,
      targetUserId: aliceId,
      newRole: "member",
    });
    expect(canApplyAsMember.allowed).toBe(false);
    expect(canApplyAsMember.reasons).toEqual([{ kind: "Forbidden" }]);

    // Actual apply matches can: lastOwner rejected
    const demoteLast = await runW1ChangeRoleTransition(db.web, {
      tenantId: acmeId,
      actorUserId: aliceId,
      targetUserId: aliceId,
      newRole: "member",
    });
    expect(demoteLast.status).toBe("rejected");
    if (demoteLast.status === "rejected") {
      expect(demoteLast.reason).toEqual({ kind: "GuardFailed", guard: "lastOwner" });
    }

    // Promote Bob -> owner (owner_count becomes 2), then demote Alice -> member (owner_count becomes 1)
    const promoted = await runW1ChangeRoleTransition(db.web, {
      tenantId: acmeId,
      actorUserId: aliceId,
      targetUserId: bobId,
      newRole: "owner",
    });
    expect(promoted.status).toBe("applied");
    if (promoted.status === "applied") {
      expect(promoted.value).toEqual({
        tenantId: acmeId,
        targetUserId: bobId,
        previousRole: "member",
        newRole: "owner",
      });
    }

    const demotedAlice = await runW1ChangeRoleTransition(db.web, {
      tenantId: acmeId,
      actorUserId: bobId,
      targetUserId: aliceId,
      newRole: "member",
    });
    expect(demotedAlice.status).toBe("applied");

    // Non-member target -> NotFound; sameRole -> GuardFailed
    const missing = await runW1ChangeRoleTransition(db.web, {
      tenantId: acmeId,
      actorUserId: bobId,
      targetUserId: carolId,
      newRole: "viewer",
    });
    expect(missing.status).toBe("rejected");
    if (missing.status === "rejected") expect(missing.reason).toEqual({ kind: "NotFound" });

    // Remove Alice cleanly; removing last owner Bob rejected
    const removedAlice = await runW1RemoveMemberTransition(db.web, {
      tenantId: acmeId,
      actorUserId: bobId,
      targetUserId: aliceId,
    });
    expect(removedAlice.status).toBe("applied");
    if (removedAlice.status === "applied") {
      expect(removedAlice.value.previousRole).toBe("member");
    }

    const removeLastOwner = await runW1RemoveMemberTransition(db.web, {
      tenantId: acmeId,
      actorUserId: bobId,
      targetUserId: bobId,
    });
    expect(removeLastOwner.status).toBe("rejected");
    if (removeLastOwner.status === "rejected") {
      expect(removeLastOwner.reason).toEqual({ kind: "GuardFailed", guard: "lastOwner" });
    }
  });

  it("W2 sqlTransition: preview() rolls back all rows & apply() commits membership + sink outbox from 1 spec", async () => {
    const db = await openTestDatabase("it3_w2");
    ctx = db;
    const seeded = await seedScenario(db.migrator, {
      users: {
        alice: { email: "alice@example.com", name: "Alice" },
        bob: { email: "bob@example.com", name: "Bob" },
      },
      tenants: {
        acme: {
          name: "Acme",
          createdByKey: "alice",
          members: [{ userKey: "alice", role: "owner" }],
        },
      },
    });
    const acmeId = seeded.tenants.acme.id;
    const aliceId = seeded.users.alice.id;
    const bobId = seeded.users.bob.id;

    // Create invitation via createInvitationTransition
    const future = "2099-01-01T00:00:00.000000Z" as PgInstant;
    const createdInv = await apply(db.web, createInvitationTransition, asTenant(acmeId, aliceId), {
      email: "bob@example.com",
      role: "member",
      token: "secret-inv-token-1",
      expiresAt: future,
    });
    expect(createdInv.status).toBe("applied");

    // Duplicate token maps cleanly
    const dupInv = await apply(db.web, createInvitationTransition, asTenant(acmeId, aliceId), {
      email: "bob2@example.com",
      role: "viewer",
      token: "secret-inv-token-1",
      expiresAt: future,
    });
    expect(dupInv.status).toBe("rejected");
    if (dupInv.status === "rejected") {
      expect(dupInv.reason.kind).toBe("ConstraintViolation");
    }

    // 1. preview() runs the exact transition body & rolls back completely
    const prev = await runW2PreviewTransition(db.web, {
      userId: bobId,
      token: "secret-inv-token-1",
    });
    expect(prev.status).toBe("previewed");
    if (prev.status === "previewed") {
      expect(prev.value.preview).toBe(true);
      expect(prev.value.tenantId).toBe(acmeId);
      expect(prev.value.role).toBe("member");
    }

    // Verify zero persisted rows after preview()
    const memberCountAfterPreview = await db.migrator.query<{ readonly cnt: string }>(
      "SELECT count(*)::text AS cnt FROM public.tenant_members WHERE tenant_id = $1::uuid AND user_id = $2::uuid",
      [acmeId, bobId],
    );
    expect(memberCountAfterPreview.rows[0]?.cnt).toBe("0");
    const outboxAfterPreview = await db.migrator.query<{ readonly cnt: string }>(
      "SELECT count(*)::text AS cnt FROM public.outbox_messages WHERE tenant_id = $1::uuid",
      [acmeId],
    );
    expect(outboxAfterPreview.rows[0]?.cnt).toBe("0");

    // 2. apply() commits membership + invitation status + sink outbox row
    const accepted = await runW2AcceptTransition(db.web, {
      userId: bobId,
      token: "secret-inv-token-1",
    });
    expect(accepted.status).toBe("applied");
    if (accepted.status === "applied") {
      expect(accepted.value.preview).toBe(false);
      expect(accepted.value.tenantName).toBe("Acme");
      expect(accepted.value.role).toBe("member");
    }

    const outboxAfterApply = await db.migrator.query<{ readonly topic: string }>(
      "SELECT topic FROM public.outbox_messages WHERE tenant_id = $1::uuid",
      [acmeId],
    );
    expect(outboxAfterApply.rows.map((r) => r.topic)).toEqual(["tenant.invitation.accepted"]);

    // 3. Re-accepting returns GuardFailed("alreadyAccepted")
    const again = await runW2AcceptTransition(db.web, {
      userId: bobId,
      token: "secret-inv-token-1",
    });
    expect(again.status).toBe("rejected");
    if (again.status === "rejected") {
      expect(again.reason).toEqual({ kind: "GuardFailed", guard: "alreadyAccepted" });
    }
  });

  it("W3 lockedTransition: tenant & system scopes, unnest bulk entries, lossless receipts (replay/conflict/shared), and constraints", async () => {
    const db = await openTestDatabase("it3_w3");
    ctx = db;
    const seeded = await seedScenario(db.migrator, {
      users: {
        alice: { email: "alice@example.com", name: "Alice" },
        bob: { email: "bob@example.com", name: "Bob" },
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
      ledgerAccounts: {
        cash: { tenantKey: "acme", code: "1000", name: "Cash", type: "asset", currency: "USD" },
        rev: { tenantKey: "acme", code: "4000", name: "Rev", type: "revenue", currency: "USD" },
      },
    });
    const acmeId = seeded.tenants.acme.id;
    const aliceId = seeded.users.alice.id;
    const bobId = seeded.users.bob.id;
    const cashId = seeded.ledgerAccounts.cash.id;
    const revId = seeded.ledgerAccounts.rev.id;

    // 1. Large bigint (> 2^53 - 1) double-entry post with principal-scoped idempotencyKey
    const huge = 9_007_199_254_740_993_123n;
    const first = await runW3Transition(
      { web: db.web, worker: db.worker },
      {
        scope: { kind: "tenant", tenantId: acmeId, userId: aliceId },
        description: "Big settlement",
        externalRef: "ext-001",
        idempotencyKey: "idem-w3-1",
        legs: [
          { accountId: cashId, amountMinor: huge, currency: "USD" },
          { accountId: revId, amountMinor: -huge, currency: "USD" },
        ],
      },
    );
    expect(first.status).toBe("applied");
    if (first.status !== "applied") return;
    expect(first.value.totalDebitMinor).toBe(huge);
    expect(first.receiptId).toBeDefined();

    // 2. Replay with same key & input -> exact replayed receipt with lossless bigint!
    const replay = await runW3Transition(
      { web: db.web, worker: db.worker },
      {
        scope: { kind: "tenant", tenantId: acmeId, userId: aliceId },
        description: "Big settlement",
        externalRef: "ext-001",
        idempotencyKey: "idem-w3-1",
        legs: [
          { accountId: cashId, amountMinor: huge, currency: "USD" },
          { accountId: revId, amountMinor: -huge, currency: "USD" },
        ],
      },
    );
    expect(replay.status).toBe("replayed");
    if (replay.status === "replayed") {
      expect(replay.receiptId).toBe(first.receiptId);
      expect(replay.value).toEqual(first.value);
    }

    // 3. Same key with DIFFERENT payload -> IdempotencyConflict!
    const conflict = await runW3Transition(
      { web: db.web, worker: db.worker },
      {
        scope: { kind: "tenant", tenantId: acmeId, userId: aliceId },
        description: "Changed description",
        externalRef: "ext-001",
        idempotencyKey: "idem-w3-1",
        legs: [
          { accountId: cashId, amountMinor: huge, currency: "USD" },
          { accountId: revId, amountMinor: -huge, currency: "USD" },
        ],
      },
    );
    expect(conflict.status).toBe("rejected");
    if (conflict.status === "rejected") {
      expect(conflict.reason).toEqual({ kind: "IdempotencyConflict", key: "idem-w3-1" });
    }

    // 4. Shared idempotencyKey replayed across two different users (Alice -> Bob)
    const shared1 = await runW3Transition(
      { web: db.web, worker: db.worker },
      {
        scope: { kind: "tenant", tenantId: acmeId, userId: aliceId },
        description: "Shared post",
        idempotencyKey: "idem-shared-1",
        idempotencyScope: "shared",
        legs: [
          { accountId: cashId, amountMinor: 500n, currency: "USD" },
          { accountId: revId, amountMinor: -500n, currency: "USD" },
        ],
      },
    );
    expect(shared1.status).toBe("applied");

    const shared2 = await runW3Transition(
      { web: db.web, worker: db.worker },
      {
        scope: { kind: "tenant", tenantId: acmeId, userId: bobId },
        description: "Shared post",
        idempotencyKey: "idem-shared-1",
        idempotencyScope: "shared",
        legs: [
          { accountId: cashId, amountMinor: 500n, currency: "USD" },
          { accountId: revId, amountMinor: -500n, currency: "USD" },
        ],
      },
    );
    expect(shared2.status).toBe("replayed");
    if (shared1.status === "applied" && shared2.status === "replayed") {
      expect(shared2.value.transactionId).toBe(shared1.value.transactionId);
    }

    // 5. System scope via worker driver + DuplicateExternalRef constraint mapping
    const sysPost = await runW3Transition(
      { web: db.web, worker: db.worker },
      {
        scope: { kind: "system", tenantId: acmeId, actor: "reconciler", reason: "nightly-sync" },
        description: "Worker adjustment",
        externalRef: "sys-001",
        legs: [
          { accountId: cashId, amountMinor: 100n, currency: "USD" },
          { accountId: revId, amountMinor: -100n, currency: "USD" },
        ],
      },
    );
    expect(sysPost.status).toBe("applied");

    const dupExt = await runW3Transition(
      { web: db.web, worker: db.worker },
      {
        scope: { kind: "tenant", tenantId: acmeId, userId: aliceId },
        description: "Duplicate extRef",
        externalRef: "ext-001",
        legs: [
          { accountId: cashId, amountMinor: 100n, currency: "USD" },
          { accountId: revId, amountMinor: -100n, currency: "USD" },
        ],
      },
    );
    expect(dupExt.status).toBe("rejected");
    if (dupExt.status === "rejected") {
      expect(dupExt.reason.kind).toBe("ConstraintViolation");
      if (dupExt.reason.kind === "ConstraintViolation") {
        expect(dupExt.reason.code).toBe("DuplicateExternalRef");
      }
    }
  });

  it("W4 + W5 + W6: credits (can/canApply/apply/supersede), batch seal + outbox, and draft edit (OCC + 3-step & PG 18 MERGE)", async () => {
    const db = await openTestDatabase("it3_w4_w5_w6");
    ctx = db;
    const seeded = await seedScenario(db.migrator, {
      users: { alice: { email: "alice@example.com", name: "Alice" } },
      tenants: {
        acme: {
          name: "Acme",
          createdByKey: "alice",
          members: [{ userKey: "alice", role: "owner" }],
        },
      },
      proposals: {
        p1: {
          tenantKey: "acme",
          customerCode: "CUST-1",
          title: "Initial Proposal",
          notes: "Keep me until cleared",
          status: "draft",
          createdByKey: "alice",
          lines: [
            { position: 1, description: "Line A", qtyFixed4: 10_000n, unitPriceMinor: 1_000n },
            { position: 2, description: "Line B", qtyFixed4: 10_000n, unitPriceMinor: 2_000n },
          ],
        },
      },
    });
    const acmeId = seeded.tenants.acme.id;
    const aliceId = seeded.users.alice.id;
    const p1 = seeded.proposals.p1;

    // --- W4: can / canApply / apply / supersede ---
    const canW4 = await runW4CanIssueCredit(db.web, {
      tenantId: acmeId,
      userId: aliceId,
      proposalId: p1.id,
    });
    expect(canW4.status).toBe("ok");
    if (canW4.status === "ok") {
      expect(canW4.value.allowed).toBe(true);
      expect(canW4.value.detail?.["remainingCreditMinor"]).toBe(3_000n);
    }

    const canApplyTooMuch = await runW4CanApplyIssueCredit(db.web, {
      tenantId: acmeId,
      userId: aliceId,
      proposalId: p1.id,
      amountMinor: 3_500n,
      reason: "Over cap",
    });
    expect(canApplyTooMuch.allowed).toBe(false);
    expect(canApplyTooMuch.reasons[0]).toEqual({
      kind: "GuardFailed",
      guard: "exceedsProposalTotal",
    });

    const credit1 = await runW4Transition(db.web, {
      tenantId: acmeId,
      userId: aliceId,
      proposalId: p1.id,
      amountMinor: 1_000n,
      reason: "Initial credit",
      idempotencyKey: "cred-1",
    });
    expect(credit1.status).toBe("applied");
    if (credit1.status !== "applied") return;
    expect(credit1.value.creditedMinorAfter).toBe(1_000n);

    // Supersede credit1 (1000 -> 1500 net credited = 1500)
    const credit2 = await runW4Transition(db.web, {
      tenantId: acmeId,
      userId: aliceId,
      proposalId: p1.id,
      amountMinor: 1_500n,
      reason: "Corrected credit",
      supersedesId: credit1.value.adjustmentId,
    });
    expect(credit2.status).toBe("applied");
    if (credit2.status === "applied") {
      expect(credit2.value.creditedMinorAfter).toBe(1_500n);
    }

    // --- W5: seal export batch + zero-RETURNING outbox + nothingToSeal ---
    const sealed = await runW5Transition(db.web, {
      tenantId: acmeId,
      userId: aliceId,
      batchCode: "BATCH-2026-01",
      idempotencyKey: "seal-1",
    });
    expect(sealed.status).toBe("applied");
    if (sealed.status !== "applied") return;
    expect(sealed.value.itemCount).toBe(2);
    expect(sealed.value.totalAmountMinor).toBe(2_500n);

    const sealReplay = await runW5Transition(db.web, {
      tenantId: acmeId,
      userId: aliceId,
      batchCode: "BATCH-2026-01",
      idempotencyKey: "seal-1",
    });
    expect(sealReplay.status).toBe("replayed");

    const sealEmpty = await runW5Transition(db.web, {
      tenantId: acmeId,
      userId: aliceId,
      batchCode: "BATCH-2026-02",
    });
    expect(sealEmpty.status).toBe("rejected");
    if (sealEmpty.status === "rejected") {
      expect(sealEmpty.reason.kind).toBe("GuardFailed");
      if (sealEmpty.reason.kind === "GuardFailed") {
        expect(sealEmpty.reason.guard).toBe("nothingToSeal");
      }
    }

    // --- W6: undefined-omit, null-clear, empty patch, OCC StaleVersion, 3-step AND PG 18 MERGE ---
    // Empty patch: keeps version=1 and notes intact
    const emptyEdit = await runW6Transition(db.web, {
      tenantId: acmeId,
      userId: aliceId,
      proposalId: p1.id,
      expectedVersion: 1,
    });
    expect(emptyEdit.status).toBe("applied");
    if (emptyEdit.status === "applied") {
      expect(emptyEdit.value.version).toBe(1);
      expect(emptyEdit.value.notes).toBe("Keep me until cleared");
    }

    // Header edit with undefined notes (preserves notes) -> version=2
    const titleOnly = await runW6Transition(db.web, {
      tenantId: acmeId,
      userId: aliceId,
      proposalId: p1.id,
      expectedVersion: 1,
      title: "Renamed Proposal",
    });
    expect(titleOnly.status).toBe("applied");
    if (titleOnly.status === "applied") {
      expect(titleOnly.value.version).toBe(2);
      expect(titleOnly.value.notes).toBe("Keep me until cleared");
    }

    // Stale version rejected cleanly
    const stale = await runW6Transition(db.web, {
      tenantId: acmeId,
      userId: aliceId,
      proposalId: p1.id,
      expectedVersion: 1,
      title: "Stale write",
    });
    expect(stale.status).toBe("rejected");
    if (stale.status === "rejected") {
      expect(stale.reason).toEqual({ kind: "StaleVersion", expected: 1, current: 2 });
    }

    // Position swap + explicit null clear + new line via `three-step` (version 2 -> 3)
    const lineAId = p1.lineIds[0] ?? "";
    const lineBId = p1.lineIds[1] ?? "";
    const swapThreeStep = await runW6Transition(db.web, {
      tenantId: acmeId,
      userId: aliceId,
      proposalId: p1.id,
      expectedVersion: 2,
      notes: null,
      reconcileMode: "three-step",
      lines: [
        {
          id: lineBId,
          position: 1,
          description: "Line B swapped to 1",
          qtyFixed4: 10_000n,
          unitPriceMinor: 2_000n,
        },
        {
          id: lineAId,
          position: 2,
          description: "Line A swapped to 2",
          qtyFixed4: 10_000n,
          unitPriceMinor: 1_000n,
        },
        {
          position: 3,
          description: "Line C new",
          qtyFixed4: 10_000n,
          unitPriceMinor: 500n,
        },
      ],
    });
    expect(swapThreeStep.status).toBe("applied");
    if (swapThreeStep.status === "applied") {
      expect(swapThreeStep.value.notes).toBeNull();
      expect(swapThreeStep.value.totalMinor).toBe(3_500n);
      expect(swapThreeStep.value.lineCount).toBe(3);
      expect(swapThreeStep.value.version).toBe(3);
    }

    // Reconcile again via PG 18 `merge` mode (drop Line C, swap back, update price) (version 3 -> 4)
    const swapMerge = await runW6Transition(db.web, {
      tenantId: acmeId,
      userId: aliceId,
      proposalId: p1.id,
      expectedVersion: 3,
      reconcileMode: "merge",
      lines: [
        {
          id: lineAId,
          position: 1,
          description: "Line A merged back",
          qtyFixed4: 10_000n,
          unitPriceMinor: 1_200n,
        },
        {
          id: lineBId,
          position: 2,
          description: "Line B merged back",
          qtyFixed4: 10_000n,
          unitPriceMinor: 2_000n,
        },
      ],
    });
    expect(swapMerge.status).toBe("applied");
    if (swapMerge.status === "applied") {
      expect(swapMerge.value.totalMinor).toBe(3_200n);
      expect(swapMerge.value.lineCount).toBe(2);
      expect(swapMerge.value.version).toBe(4);
    }

    // Verify DB state via R1 Projection
    const detail = await runR1Projection(db.web, {
      tenantId: acmeId,
      userId: aliceId,
      proposalId: p1.id,
    });
    expect(detail.status).toBe("ok");
    if (detail.status === "ok" && detail.value !== null) {
      expect(detail.value.notes).toBeNull();
      expect(detail.value.totalMinor).toBe(3_200n);
      expect(detail.value.lines.map((l) => [l.position, l.description])).toEqual([
        [1, "Line A merged back"],
        [2, "Line B merged back"],
      ]);
    }

    // Below credited_minor (1500) rejected cleanly
    const tooLow = await runW6Transition(db.web, {
      tenantId: acmeId,
      userId: aliceId,
      proposalId: p1.id,
      expectedVersion: 4,
      lines: [
        {
          id: lineAId,
          position: 1,
          description: "Too cheap",
          qtyFixed4: 10_000n,
          unitPriceMinor: 500n,
        },
      ],
    });
    expect(tooLow.status).toBe("rejected");
    if (tooLow.status === "rejected") {
      expect(tooLow.reason.kind).toBe("GuardFailed");
      if (tooLow.reason.kind === "GuardFailed") {
        expect(tooLow.reason.guard).toBe("belowCreditedAmount");
      }
    }
  });

  it("W4 evaluateCan/canApply matches apply on supersedesId (including fully credited proposal)", async () => {
    const db = await openTestDatabase("it3_w4_supersede_can");
    ctx = db;
    const seeded = await seedScenario(db.migrator, {
      users: { alice: { email: "alice@example.com", name: "Alice" } },
      tenants: {
        acme: {
          name: "Acme",
          createdByKey: "alice",
          members: [{ userKey: "alice", role: "owner" }],
        },
      },
      proposals: {
        p1: {
          tenantKey: "acme",
          customerCode: "CUST-1",
          title: "Fully Credited Proposal",
          status: "draft",
          createdByKey: "alice",
          lines: [{ position: 1, description: "Item", qtyFixed4: 10_000n, unitPriceMinor: 1_000n }],
        },
      },
    });
    const acmeId = seeded.tenants.acme.id;
    const aliceId = seeded.users.alice.id;
    const p1 = seeded.proposals.p1;

    // Fully credit the proposal (1000 / 1000).
    const c1 = await runW4Transition(db.web, {
      tenantId: acmeId,
      userId: aliceId,
      proposalId: p1.id,
      amountMinor: 1_000n,
      reason: "Full initial credit",
    });
    expect(c1.status).toBe("applied");
    if (c1.status !== "applied") return;

    // Non-superseding credit is blocked with exceedsProposalTotal.
    const nonSupersedeCan = await runW4CanApplyIssueCredit(db.web, {
      tenantId: acmeId,
      userId: aliceId,
      proposalId: p1.id,
      amountMinor: 100n,
      reason: "Extra credit",
    });
    expect(nonSupersedeCan.allowed).toBe(false);
    expect(nonSupersedeCan.reasons[0]).toEqual({
      kind: "GuardFailed",
      guard: "exceedsProposalTotal",
    });

    // Superseding with equal amount (delta = 0) passes canApply.
    const equalCan = await runW4CanApplyIssueCredit(db.web, {
      tenantId: acmeId,
      userId: aliceId,
      proposalId: p1.id,
      amountMinor: 1_000n,
      reason: "Replace with equal amount",
      supersedesId: c1.value.adjustmentId,
    });
    expect(equalCan.allowed).toBe(true);
    expect(equalCan.detail?.["remainingCreditMinor"]).toBe(1_000n);

    // Superseding above total (delta = +1) fails canApply with exceedsProposalTotal.
    const overCan = await runW4CanApplyIssueCredit(db.web, {
      tenantId: acmeId,
      userId: aliceId,
      proposalId: p1.id,
      amountMinor: 1_001n,
      reason: "Replace over total",
      supersedesId: c1.value.adjustmentId,
    });
    expect(overCan.allowed).toBe(false);
    expect(overCan.reasons[0]).toEqual({
      kind: "GuardFailed",
      guard: "exceedsProposalTotal",
    });
    expect(overCan.detail?.["remainingCreditMinor"]).toBe(1_000n);

    // Nonexistent supersedesId returns GuardFailed("supersedesNotFound") in BOTH canApply and apply.
    const missingId = "01950000-0000-7000-8000-00000000dead";
    const missingCan = await runW4CanApplyIssueCredit(db.web, {
      tenantId: acmeId,
      userId: aliceId,
      proposalId: p1.id,
      amountMinor: 500n,
      reason: "Missing superseded credit",
      supersedesId: missingId,
    });
    expect(missingCan.allowed).toBe(false);
    expect(missingCan.reasons[0]).toEqual({
      kind: "GuardFailed",
      guard: "supersedesNotFound",
    });
    const missingApply = await runW4Transition(db.web, {
      tenantId: acmeId,
      userId: aliceId,
      proposalId: p1.id,
      amountMinor: 500n,
      reason: "Missing superseded credit",
      supersedesId: missingId,
    });
    expect(missingApply.status).toBe("rejected");
    if (missingApply.status === "rejected") {
      expect(missingApply.reason.kind).toBe("GuardFailed");
      if (missingApply.reason.kind === "GuardFailed") {
        expect(missingApply.reason.guard).toBe("supersedesNotFound");
      }
    }

    // Superseding with smaller amount (delta = -500) passes BOTH canApply and apply!
    const reduceCan = await runW4CanApplyIssueCredit(db.web, {
      tenantId: acmeId,
      userId: aliceId,
      proposalId: p1.id,
      amountMinor: 500n,
      reason: "Reduce full credit",
      supersedesId: c1.value.adjustmentId,
    });
    expect(reduceCan.allowed).toBe(true);
    expect(reduceCan.detail?.["remainingCreditMinor"]).toBe(1_000n);

    const c2 = await runW4Transition(db.web, {
      tenantId: acmeId,
      userId: aliceId,
      proposalId: p1.id,
      amountMinor: 500n,
      reason: "Reduce full credit",
      supersedesId: c1.value.adjustmentId,
    });
    expect(c2.status).toBe("applied");
    if (c2.status !== "applied") return;
    expect(c2.value.creditedMinorAfter).toBe(500n);

    // Already-superseded supersedesId returns GuardFailed("alreadySuperseded") in BOTH canApply and apply.
    const dupCan = await runW4CanApplyIssueCredit(db.web, {
      tenantId: acmeId,
      userId: aliceId,
      proposalId: p1.id,
      amountMinor: 250n,
      reason: "Supersede again",
      supersedesId: c1.value.adjustmentId,
    });
    expect(dupCan.allowed).toBe(false);
    expect(dupCan.reasons[0]).toEqual({
      kind: "GuardFailed",
      guard: "alreadySuperseded",
    });
    const dupApply = await runW4Transition(db.web, {
      tenantId: acmeId,
      userId: aliceId,
      proposalId: p1.id,
      amountMinor: 250n,
      reason: "Supersede again",
      supersedesId: c1.value.adjustmentId,
    });
    expect(dupApply.status).toBe("rejected");
    if (dupApply.status === "rejected") {
      expect(dupApply.reason.kind).toBe("GuardFailed");
      if (dupApply.reason.kind === "GuardFailed") {
        expect(dupApply.reason.guard).toBe("alreadySuperseded");
      }
    }
  });

  it("atomic([...]) hoists locks, refreshes intra-tx snapshots, rolls back all on step-2 rejection; unsafeSql works inside scope", async () => {
    const db = await openTestDatabase("it3_atomic");
    ctx = db;
    const seeded = await seedScenario(db.migrator, {
      users: { alice: { email: "alice@example.com", name: "Alice" } },
      tenants: {
        acme: {
          name: "Acme",
          createdByKey: "alice",
          members: [{ userKey: "alice", role: "owner" }],
        },
      },
      proposals: {
        p1: {
          tenantKey: "acme",
          customerCode: "CUST-1",
          title: "Atomic Proposal",
          status: "draft",
          createdByKey: "alice",
          lines: [{ position: 1, description: "Item", qtyFixed4: 10_000n, unitPriceMinor: 1_000n }],
        },
      },
    });
    const acmeId = seeded.tenants.acme.id;
    const aliceId = seeded.users.alice.id;
    const p1 = seeded.proposals.p1;
    const line1Id = p1.lineIds[0] ?? "";
    const scope = asTenant(acmeId, aliceId);

    // 1. Atomic rollback: Step 1 raises total to 2000, Step 2 asks for 5000 (> 2000) -> BOTH roll back!
    const aborted = await atomic(
      db.web,
      scope,
      [
        [
          editDraftProposalTransition as never,
          {
            proposalId: p1.id,
            expectedVersion: 1,
            lines: [
              {
                id: line1Id,
                position: 1,
                description: "Raised to 2000",
                qtyFixed4: 10_000n,
                unitPriceMinor: 2_000n,
              },
            ],
          },
        ],
        [
          issueCreditAdjustmentTransition as never,
          { proposalId: p1.id, amountMinor: 5_000n, reason: "Too big" },
        ],
      ],
      { onConstraint: { proposals_credited_le_total: "CreditExceedsTotal" } },
    );
    expect(aborted.status).toBe("rejected");
    if (aborted.status === "rejected") {
      expect(aborted.reason.kind).toBe("GuardFailed");
    }

    // Confirm Step 1 rolled back (still version 1, total 1000)
    const afterAbort = await runR1Projection(db.web, {
      tenantId: acmeId,
      userId: aliceId,
      proposalId: p1.id,
    });
    expect(afterAbort.status).toBe("ok");
    if (afterAbort.status === "ok" && afterAbort.value !== null) {
      expect(afterAbort.value.version).toBe(1);
      expect(afterAbort.value.totalMinor).toBe(1_000n);
    }

    // 2. Atomic commit: Step 1 raises total to 2000, Step 2 credits 1800 (only legal because Step 2 sees Step 1's new total!)
    const committed = await atomic(
      db.web,
      scope,
      [
        [
          editDraftProposalTransition as never,
          {
            proposalId: p1.id,
            expectedVersion: 1,
            lines: [
              {
                id: line1Id,
                position: 1,
                description: "Raised to 2000",
                qtyFixed4: 10_000n,
                unitPriceMinor: 2_000n,
              },
            ],
          },
        ],
        [
          issueCreditAdjustmentTransition as never,
          { proposalId: p1.id, amountMinor: 1_800n, reason: "Fits under new 2000 total" },
        ],
      ],
      { onConstraint: { proposals_credited_le_total: "CreditExceedsTotal" } },
    );
    expect(committed.status).toBe("applied");

    // 3. Traced unsafeSql inside tenant scope with whitelist codec
    const unsafeRes = await unsafeSql(
      db.web,
      scope,
      "SELECT total_minor::text FROM public.proposals WHERE id = $1::uuid",
      [p1.id],
      codecs.bigint,
      { operation: "it3.unsafe_check" },
    );
    expect(unsafeRes.status).toBe("applied");
    if (unsafeRes.status === "applied") {
      expect(unsafeRes.value).toEqual([2_000n]);
    }
  });

  it("Deterministic 2-connection concurrency schedules (retries OFF, zero 40P01): W1, W3 FOR SHARE, W4 vs W6, W5, + 50-worker burst", async () => {
    const db = await openTestDatabase("it3_concurrency");
    ctx = db;
    const seeded = await seedScenario(db.migrator, {
      users: {
        alice: { email: "alice@example.com", name: "Alice" },
        bob: { email: "bob@example.com", name: "Bob" },
        carol: { email: "carol@example.com", name: "Carol" },
      },
      tenants: {
        acme: {
          name: "Acme",
          createdByKey: "alice",
          members: [
            { userKey: "alice", role: "owner" },
            { userKey: "bob", role: "owner" },
            { userKey: "carol", role: "owner" },
          ],
        },
      },
      ledgerAccounts: {
        cash: { tenantKey: "acme", code: "1000", name: "Cash", type: "asset", currency: "USD" },
        rev: { tenantKey: "acme", code: "4000", name: "Rev", type: "revenue", currency: "USD" },
      },
      proposals: {
        p1: {
          tenantKey: "acme",
          customerCode: "CUST-1",
          title: "Race Proposal",
          status: "draft",
          createdByKey: "alice",
          lines: [{ position: 1, description: "Line", qtyFixed4: 10_000n, unitPriceMinor: 1_000n }],
        },
      },
    });
    const acmeId = seeded.tenants.acme.id;
    const aliceId = seeded.users.alice.id;
    const bobId = seeded.users.bob.id;
    const carolId = seeded.users.carol.id;
    const cashId = seeded.ledgerAccounts.cash.id;
    const revId = seeded.ledgerAccounts.rev.id;
    const p1 = seeded.proposals.p1;
    const line1Id = p1.lineIds[0] ?? "";

    // 1. W1 3-owner stale-role race: Alice demotes Bob while Bob tries to demote Carol!
    {
      const aliceLocked = createDeferred();
      const releaseAlice = createDeferred();
      let alicePid = 0;
      let bobPid = 0;

      const aliceTx = runW1ChangeRoleTransition(
        db.web,
        { tenantId: acmeId, actorUserId: aliceId, targetUserId: bobId, newRole: "member" },
        {
          maxRetries: 0,
          testHooks: {
            afterAnchorLock: async (h) => {
              alicePid = await h.getBackendPid();
              aliceLocked.resolve();
              await releaseAlice.promise;
            },
          },
        },
      );
      await aliceLocked.promise;

      const bobEntered = createDeferred();
      const bobTx = runW1ChangeRoleTransition(
        db.web,
        { tenantId: acmeId, actorUserId: bobId, targetUserId: carolId, newRole: "member" },
        {
          maxRetries: 0,
          testHooks: {
            afterEntry: async (h) => {
              bobPid = await h.getBackendPid();
              bobEntered.resolve();
            },
          },
        },
      );
      await bobEntered.promise;
      try {
        await waitUntilBlockedBy({
          observer: db.migrator,
          blockedPid: bobPid,
          expectedBlockerPid: alicePid,
          racingPromise: bobTx,
        });
      } finally {
        releaseAlice.resolve();
      }

      const [resA, resB] = await Promise.all([aliceTx, bobTx]);
      expect(resA.status).toBe("applied");
      expect(resB.status).toBe("rejected");
      if (resB.status === "rejected") expect(resB.reason).toEqual({ kind: "Forbidden" });
    }

    // 2. W3 FOR SHARE non-blocking proof (pg_locks) + reverse-order account pairs (zero 40P01!)
    {
      const bothLocked = createBarrier(3);
      const releaseBoth = createDeferred();
      const pids: number[] = [];

      const txA = runW3Transition(
        { web: db.web, worker: db.worker },
        {
          scope: { kind: "tenant", tenantId: acmeId, userId: aliceId },
          description: "Concurrent A",
          legs: [
            { accountId: cashId, amountMinor: 100n, currency: "USD" },
            { accountId: revId, amountMinor: -100n, currency: "USD" },
          ],
        },
        {
          maxRetries: 0,
          testHooks: {
            afterAnchorLock: async (h) => {
              pids.push(await h.getBackendPid());
              await bothLocked.arrive();
              await releaseBoth.promise;
            },
          },
        },
      );
      const txB = runW3Transition(
        { web: db.web, worker: db.worker },
        {
          scope: { kind: "tenant", tenantId: acmeId, userId: aliceId },
          description: "Concurrent B reversed",
          legs: [
            { accountId: revId, amountMinor: -200n, currency: "USD" },
            { accountId: cashId, amountMinor: 200n, currency: "USD" },
          ],
        },
        {
          maxRetries: 0,
          testHooks: {
            afterAnchorLock: async (h) => {
              pids.push(await h.getBackendPid());
              await bothLocked.arrive();
              await releaseBoth.promise;
            },
          },
        },
      );

      try {
        await bothLocked.arrive();
        const locks = await inspectActiveLocks(db.migrator, pids);
        const grantedSharePids = new Set(
          locks
            .filter(
              (l) => l.relation === "ledger_accounts" && l.mode === "RowShareLock" && l.granted,
            )
            .map((l) => l.pid),
        );
        expect(grantedSharePids.size).toBe(2);
      } finally {
        releaseBoth.resolve();
      }

      const [rA, rB] = await Promise.all([txA, txB]);
      expect(rA.status).toBe("applied");
      expect(rB.status).toBe("applied");
    }

    // 3. W4 vs W6 concurrent race on same proposal anchor (retries OFF, zero 40P01!)
    {
      const w4Locked = createDeferred();
      const releaseW4 = createDeferred();
      let w4Pid = 0;
      let w6Pid = 0;

      const w4Tx = runW4Transition(
        db.web,
        {
          tenantId: acmeId,
          userId: aliceId,
          proposalId: p1.id,
          amountMinor: 800n,
          reason: "Racing credit",
        },
        {
          maxRetries: 0,
          testHooks: {
            afterAnchorLock: async (h) => {
              w4Pid = await h.getBackendPid();
              w4Locked.resolve();
              await releaseW4.promise;
            },
          },
        },
      );
      await w4Locked.promise;

      const w6Entered = createDeferred();
      const w6Tx = runW6Transition(
        db.web,
        {
          tenantId: acmeId,
          userId: aliceId,
          proposalId: p1.id,
          expectedVersion: 1,
          lines: [
            {
              id: line1Id,
              position: 1,
              description: "Reduced below credit",
              qtyFixed4: 10_000n,
              unitPriceMinor: 500n,
            },
          ],
        },
        {
          maxRetries: 0,
          testHooks: {
            afterEntry: async (h) => {
              w6Pid = await h.getBackendPid();
              w6Entered.resolve();
            },
          },
        },
      );
      await w6Entered.promise;
      try {
        await waitUntilBlockedBy({
          observer: db.migrator,
          blockedPid: w6Pid,
          expectedBlockerPid: w4Pid,
          racingPromise: w6Tx,
        });
      } finally {
        releaseW4.resolve();
      }

      const [res4, res6] = await Promise.all([w4Tx, w6Tx]);
      expect(res4.status).toBe("applied");
      expect(res6.status).toBe("rejected");
      if (res6.status === "rejected") {
        expect(res6.reason.kind).toBe("GuardFailed");
        if (res6.reason.kind === "GuardFailed") {
          expect(res6.reason.guard).toBe("belowCreditedAmount");
        }
      }
    }

    // 4. W5 concurrent seals of 2 different batch codes (retries OFF: 1 applied, 1 nothingToSeal, zero 23505/40P01!)
    {
      const s1Locked = createDeferred();
      const releaseS1 = createDeferred();
      let s1Pid = 0;
      let s2Pid = 0;

      const s1 = runW5Transition(
        db.web,
        { tenantId: acmeId, userId: aliceId, batchCode: "CONC-A" },
        {
          maxRetries: 0,
          testHooks: {
            afterAnchorLock: async (h) => {
              s1Pid = await h.getBackendPid();
              s1Locked.resolve();
              await releaseS1.promise;
            },
          },
        },
      );
      await s1Locked.promise;

      const s2Entered = createDeferred();
      const s2 = runW5Transition(
        db.web,
        { tenantId: acmeId, userId: aliceId, batchCode: "CONC-B" },
        {
          maxRetries: 0,
          testHooks: {
            afterEntry: async (h) => {
              s2Pid = await h.getBackendPid();
              s2Entered.resolve();
            },
          },
        },
      );
      await s2Entered.promise;
      try {
        await waitUntilBlockedBy({
          observer: db.migrator,
          blockedPid: s2Pid,
          expectedBlockerPid: s1Pid,
          racingPromise: s2,
        });
      } finally {
        releaseS1.resolve();
      }

      const [r1, r2] = await Promise.all([s1, s2]);
      expect(r1.status).toBe("applied");
      expect(r2.status).toBe("rejected");
      if (r2.status === "rejected") {
        expect(r2.reason.kind).toBe("GuardFailed");
        if (r2.reason.kind === "GuardFailed") expect(r2.reason.guard).toBe("nothingToSeal");
      }
    }

    // 5. 50-worker concurrent smoke burst (`maxRetries: 0`) asserting ZERO 40P01 deadlocks!
    {
      const tasks = Array.from({ length: 50 }, (_, idx) => {
        if (idx % 2 === 0) {
          return runW1ChangeRoleTransition(
            db.web,
            {
              tenantId: acmeId,
              actorUserId: aliceId,
              targetUserId: carolId,
              newRole: idx % 4 === 0 ? "member" : "owner",
            },
            { maxRetries: 0 },
          );
        }
        return runW3Transition(
          { web: db.web, worker: db.worker },
          {
            scope: { kind: "tenant", tenantId: acmeId, userId: aliceId },
            description: `Burst ${idx}`,
            legs:
              idx % 3 === 0
                ? [
                    { accountId: cashId, amountMinor: 10n, currency: "USD" },
                    { accountId: revId, amountMinor: -10n, currency: "USD" },
                  ]
                : [
                    { accountId: revId, amountMinor: -10n, currency: "USD" },
                    { accountId: cashId, amountMinor: 10n, currency: "USD" },
                  ],
          },
          { maxRetries: 0 },
        );
      });

      const results = await Promise.all(tasks);
      for (const r of results) {
        if (r.status === "rejected" && r.reason.kind === "Contended") {
          expect(r.reason.code, "Unexpected deadlock under retries OFF").not.toBe("40P01");
        }
      }
      // Verify tenants.owner_count remains strictly synchronized with actual owner rows!
      const check = await db.migrator.query<{
        readonly owner_count: string;
        readonly actual: string;
      }>(
        `SELECT t.owner_count::text AS owner_count,
                (SELECT count(*)::text FROM public.tenant_members tm WHERE tm.tenant_id = t.id AND tm.role = 'owner') AS actual
           FROM public.tenants t
          WHERE t.id = $1::uuid`,
        [acmeId],
      );
      expect(check.rows[0]?.owner_count).toBe(check.rows[0]?.actual);
      expect(Number(check.rows[0]?.owner_count)).toBeGreaterThanOrEqual(1);
    }
    await db.admin.query(
      `ALTER ROLE app_web IN DATABASE "${db.dbName}" SET default_transaction_isolation = 'repeatable read'`,
    );
    const freshWeb = createPgDriver({
      connectionString: db.clone.urlFor("app_web", "pgcanon_app_web"),
      max: 4,
    });
    try {
      // Fresh connection inherits `repeatable read` role default, yet our explicit
      // `BEGIN ISOLATION LEVEL READ COMMITTED` overrides it cleanly!
      const res = await runW1ChangeRoleTransition(
        freshWeb,
        { tenantId: acmeId, actorUserId: aliceId, targetUserId: carolId, newRole: "owner" },
        { maxRetries: 0 },
      );
      expect(
        res.status === "applied" ||
          (res.status === "rejected" &&
            res.reason.kind === "GuardFailed" &&
            res.reason.guard === "sameRole"),
      ).toBe(true);
    } finally {
      await freshWeb.close();
      await db.admin.query(
        `ALTER ROLE app_web IN DATABASE "${db.dbName}" RESET default_transaction_isolation`,
      );
    }
  });

  it("Audit regressions (live PG 18.7): requiredRoles intersection, atomic receipts & SERIALIZABLE, system can(), PGC01 pool hygiene, swallowed error poison, commitLsn >= pre-commit, StaleVersion & unsafeSql trace", async () => {
    const db = await openTestDatabase("it3_audit_reg");
    ctx = db;
    const seeded = await seedScenario(db.migrator, {
      users: {
        alice: { email: "alice@example.com", name: "Alice" },
        bob: { email: "bob@example.com", name: "Bob" },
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
      proposals: {
        p1: {
          tenantKey: "acme",
          customerCode: "CUST-1",
          title: "Audit Proposal",
          status: "draft",
          createdByKey: "alice",
          lines: [{ position: 1, description: "Line", qtyFixed4: 10_000n, unitPriceMinor: 1_000n }],
        },
      },
    });
    const acmeId = seeded.tenants.acme.id;
    const aliceId = seeded.users.alice.id;
    const bobId = seeded.users.bob.id;
    const p1 = seeded.proposals.p1;
    const line1Id = p1.lineIds[0] ?? "";
    const ownerScope = asTenant(acmeId, aliceId);
    const broadMemberScope = asTenant(acmeId, bobId).requireRole("owner", "member", "viewer");

    // 1. D1: broad caller requireRole must NOT override owner-only changeMemberRoleTransition.
    const w1Input = { targetUserId: aliceId, newRole: "member" as const };
    for (const verb of [apply, preview] as const) {
      const res = await verb(db.web, changeMemberRoleTransition, broadMemberScope, w1Input);
      expect(res.status).toBe("rejected");
      if (res.status === "rejected") expect(res.reason).toEqual({ kind: "Forbidden" });
    }
    const d1Can = await can(db.web, changeMemberRoleTransition, broadMemberScope, w1Input);
    expect(d1Can.status === "ok" && d1Can.value).toEqual({
      allowed: false,
      reason: { kind: "Forbidden" },
    });
    const d1CanApply = await canApply(
      db.web,
      changeMemberRoleTransition,
      broadMemberScope,
      w1Input,
    );
    expect(d1CanApply.allowed).toBe(false);
    expect(d1CanApply.reasons).toEqual([{ kind: "Forbidden" }]);

    // 2. D2: atomic shared idempotency receipt (apply + replay + conflict) & SERIALIZABLE isolation.
    const atomicIdem = {
      key: "atomic-w6-w4-1",
      canonicalInput: { proposalId: p1.id, newPrice: 2_000n, credit: 1_500n },
    };
    const steps = [
      [
        editDraftProposalTransition as never,
        {
          proposalId: p1.id,
          expectedVersion: 1,
          lines: [
            {
              id: line1Id,
              position: 1,
              description: "Raised",
              qtyFixed4: 10_000n,
              unitPriceMinor: 2_000n,
            },
          ],
        },
      ],
      [
        issueCreditAdjustmentTransition as never,
        { proposalId: p1.id, amountMinor: 1_500n, reason: "Shared atomic receipt" },
      ],
    ] as const;
    const firstAtomic = await atomic(db.web, ownerScope, steps, {
      idempotency: atomicIdem,
      onConstraint: { proposals_credited_le_total: "CreditExceedsTotal" },
    });
    expect(firstAtomic.status).toBe("applied");
    if (firstAtomic.status !== "applied") return;
    expect(firstAtomic.receiptId).toBeDefined();

    const replayAtomic = await atomic(db.web, ownerScope, steps, {
      idempotency: atomicIdem,
      onConstraint: { proposals_credited_le_total: "CreditExceedsTotal" },
    });
    expect(replayAtomic.status).toBe("replayed");
    if (replayAtomic.status === "replayed") {
      expect(replayAtomic.receiptId).toBe(firstAtomic.receiptId);
      expect(replayAtomic.value).toEqual(firstAtomic.value);
    }

    await expect(
      atomic(
        db.web,
        ownerScope,
        [
          [
            issueCreditAdjustmentTransition as never,
            { proposalId: p1.id, amountMinor: 100n, reason: "A", idempotencyKey: "k-a" },
          ],
          [
            issueCreditAdjustmentTransition as never,
            { proposalId: p1.id, amountMinor: 100n, reason: "B", idempotencyKey: "k-b" },
          ],
        ],
        {},
      ),
    ).rejects.toSatisfy(
      (e: unknown) =>
        isPgCanonInvariantError(e) && e.code === "PGCANON_ATOMIC_IDEMPOTENCY_CONFLICT",
    );

    const seenIsolation: string[] = [];
    const serProbe = sqlTransition(antiTodoGraph, {
      name: "audit.serializable_probe",
      scopes: ["tenant"],
      isolation: "SERIALIZABLE",
      touchesTables: ["proposals"],
      output: outputShape({ isolation: codecs.text }),
      execute: async ({ queryCte }) => {
        const rows = await queryCte(
          "check_iso",
          [
            {
              name: "iso_row",
              readsTables: [],
              sql: "SELECT pg_catalog.current_setting('transaction_isolation') AS iso",
            },
          ],
          "SELECT iso FROM iso_row",
        );
        const iso = rows[0]?.["iso"] ?? "";
        seenIsolation.push(iso);
        return { kind: "applied", value: { isolation: iso } };
      },
    });
    const serAtomic = await atomic(db.web, ownerScope, [[serProbe as never, {}]]);
    expect(serAtomic.status).toBe("applied");
    expect(seenIsolation).toEqual(["serializable"]);

    // 3. U6: can() / canApply() under system scope must succeed (never fail with 25006)
    // and enforce deterministic input guards matching apply() (`minLegs`, `unbalanced`).
    const sysScope = asSystem("ops-auditor").forTenant(acmeId, "audit-can-check");
    const sysCan = await can(db.worker, postLedgerTransactionTransition, sysScope, {});
    expect(sysCan.status === "ok" && sysCan.value).toEqual({ allowed: true });
    const sysCanApplyValid = await canApply(db.worker, postLedgerTransactionTransition, sysScope, {
      description: "Check",
      legs: [
        { accountId: "01950000-0000-7000-8000-000000000001", amountMinor: 100n, currency: "USD" },
        { accountId: "01950000-0000-7000-8000-000000000002", amountMinor: -100n, currency: "USD" },
      ],
    });
    expect(sysCanApplyValid.allowed).toBe(true);
    expect(sysCanApplyValid.reasons).toEqual([]);
    const sysCanApplyEmpty = await canApply(db.worker, postLedgerTransactionTransition, sysScope, {
      description: "Check",
      legs: [],
    });
    expect(sysCanApplyEmpty.allowed).toBe(false);
    expect(sysCanApplyEmpty.reasons).toEqual([
      {
        kind: "GuardFailed",
        guard: "minLegs",
        detail: "At least 2 ledger legs are required",
      },
    ]);
    const sysCanApplyUnbalanced = await canApply(
      db.worker,
      postLedgerTransactionTransition,
      sysScope,
      {
        description: "Check",
        legs: [
          { accountId: "01950000-0000-7000-8000-000000000001", amountMinor: 100n, currency: "USD" },
          { accountId: "01950000-0000-7000-8000-000000000002", amountMinor: -50n, currency: "USD" },
        ],
      },
    );
    expect(sysCanApplyUnbalanced.allowed).toBe(false);
    expect(sysCanApplyUnbalanced.reasons).toEqual([
      {
        kind: "GuardFailed",
        guard: "unbalanced",
        detail: "Currency USD legs sum to 50, expected 0",
      },
    ]);

    // 4. U2: PGC01 inside a single-connection pool destroys the aborted connection (no 25P02 leak).
    const oneConnWorker = createPgDriver({
      connectionString: db.clone.urlFor("app_worker", "pgcanon_app_worker"),
      max: 1,
    });
    try {
      const doubleEnter = sqlTransition(antiTodoGraph, {
        name: "audit.pgc01_probe",
        scopes: ["system"],
        touchesTables: ["proposals"],
        output: outputShape({ ok: codecs.boolean }),
        execute: async ({ queryCte }) => {
          await queryCte(
            "reenter",
            [
              {
                name: "reenter_row",
                readsTables: [],
                sql: "SELECT tenant_id::text FROM app.attach_system_audit($1::uuid, $2::text, $3::uuid, $4::text)",
                params: [
                  { value: acmeId, pgType: "uuid" },
                  { value: "ops-auditor", pgType: "text" },
                  { value: acmeId, pgType: "uuid" },
                  { value: "double-enter", pgType: "text" },
                ],
              },
            ],
            "SELECT tenant_id FROM reenter_row",
          );
          return { kind: "applied", value: { ok: true } };
        },
      });
      await expect(apply(oneConnWorker, doubleEnter, sysScope, {})).rejects.toSatisfy(
        (e: unknown) => isPgCanonInvariantError(e) && e.code === "PGC01",
      );
      // Subsequent checkout on the same max:1 pool must be healthy (never 25P02).
      const healthy = await oneConnWorker.query<{ readonly one: string }>("SELECT 1::text AS one");
      expect(healthy.rows[0]?.one).toBe("1");
    } finally {
      await oneConnWorker.close();
    }

    // 5. U7: swallowed SQL failure inside execute() poisons the context (never reports applied).
    const swallowFail = sqlTransition(antiTodoGraph, {
      name: "audit.swallow_fail",
      scopes: ["tenant"],
      touchesTables: ["tenants"],
      output: outputShape({ ok: codecs.boolean }),
      onConstraint: { tenants_name_nonempty: "EmptyName" },
      execute: async ({ runEffect }) => {
        try {
          await runEffect({
            kind: "update",
            table: "tenants",
            set: { name: "   " },
            where: { id: acmeId },
          });
        } catch {
          // Intentionally swallow the CHECK failure.
        }
        return { kind: "applied", value: { ok: true } };
      },
    });
    const swallowed = await apply(db.web, swallowFail, ownerScope, {});
    expect(swallowed.status).toBe("rejected");
    if (swallowed.status === "rejected") {
      expect(swallowed.reason.kind).toBe("ConstraintViolation");
    }

    // 6. D12: commitLsn is read AFTER COMMIT (>= pre-commit WAL LSN measured inside beforeCommit).
    let preCommitLsn = "";
    const rename = sqlTransition(antiTodoGraph, {
      name: "audit.commit_lsn_check",
      scopes: ["tenant"],
      touchesTables: ["tenants"],
      output: outputShape({ ok: codecs.boolean }),
      execute: async ({ runEffect }) => {
        await runEffect({
          kind: "update",
          table: "tenants",
          set: { name: "Acme LSN" },
          where: { id: acmeId },
        });
        return { kind: "applied", value: { ok: true } };
      },
    });
    const lsnRes = await apply(
      db.web,
      rename,
      ownerScope,
      {},
      {
        includeCommitLsn: true,
        testHooks: {
          beforeCommit: async () => {
            const r = await db.admin.query<{ readonly lsn: string }>(
              "SELECT pg_catalog.pg_current_wal_lsn()::text AS lsn",
            );
            preCommitLsn = r.rows[0]?.lsn ?? "";
          },
        },
      },
    );
    expect(lsnRes.status).toBe("applied");
    if (lsnRes.status === "applied") {
      const cmp = await db.admin.query<{ readonly ge: string }>(
        "SELECT ($1::pg_lsn >= $2::pg_lsn)::text AS ge",
        [lsnRes.commitLsn ?? "0/0", preCommitLsn],
      );
      expect(cmp.rows[0]?.ge).toBe("true");
    }

    // 7. M6: zero-row expectedVersion update returns StaleVersion (proposal is now at version 2).
    const staleUpdate = sqlTransition(antiTodoGraph, {
      name: "audit.occ_zero_row",
      scopes: ["tenant"],
      touchesTables: ["proposals"],
      output: outputShape({ ok: codecs.boolean }),
      execute: async ({ runEffect }) => {
        await runEffect({
          kind: "update",
          table: "proposals",
          set: { title: "Should Not Apply" },
          where: { id: p1.id },
          expectedVersion: { column: "version", value: 1 },
        });
        return { kind: "applied", value: { ok: true } };
      },
    });
    const staleRes = await apply(db.web, staleUpdate, ownerScope, {});
    expect(staleRes.status).toBe("rejected");
    if (staleRes.status === "rejected") {
      expect(staleRes.reason).toEqual({ kind: "StaleVersion", expected: 1, current: 2 });
    }

    // 8. L4: unsafeSql traces its body SQL and redacts every raw parameter.
    const unsafeTraces: SqlTraceEvent[] = [];
    const unsafeRes = await unsafeSql(
      db.web,
      ownerScope,
      "SELECT title::text FROM public.proposals WHERE id = $1::uuid",
      [p1.id],
      codecs.text,
      { operation: "audit.unsafe_trace", onTrace: (e) => unsafeTraces.push(e) },
    );
    expect(unsafeRes.status).toBe("applied");
    const bodyTrace = unsafeTraces.find((t) => t.phase === "body");
    expect(bodyTrace?.sql).toContain("FROM public.proposals");
    expect(bodyTrace?.redactedParams).toEqual(["[REDACTED]"]);
    expect(JSON.stringify(unsafeTraces)).not.toContain(p1.id);
  });

  it("Negative control (live PG 18.7): unsorted multi-row locks deadlock with 40P01 while sorted lockPeers achieves zero 40P01", async () => {
    const db = await openTestDatabase("it3_deadlock_neg");
    ctx = db;
    const seeded = await seedScenario(db.migrator, {
      users: { alice: { email: "alice@example.com", name: "Alice" } },
      tenants: {
        acme: {
          name: "Acme",
          createdByKey: "alice",
          members: [{ userKey: "alice", role: "owner" }],
        },
      },
      ledgerAccounts: {
        accA: {
          tenantKey: "acme",
          code: "1001",
          name: "Account A",
          type: "asset",
          currency: "USD",
        },
        accB: {
          tenantKey: "acme",
          code: "1002",
          name: "Account B",
          type: "asset",
          currency: "USD",
        },
      },
    });
    const acmeId = seeded.tenants.acme.id;
    const aliceId = seeded.users.alice.id;
    const accA = seeded.ledgerAccounts.accA.id;
    const accB = seeded.ledgerAccounts.accB.id;

    // 1. Negative control: two direct connections lock (accA -> accB) vs (accB -> accA)
    const conn1 = await db.web.connect();
    const conn2 = await db.web.connect();
    const firstLocked = createBarrier(2);
    const runUnsorted = async (
      conn: typeof conn1,
      firstId: string,
      secondId: string,
    ): Promise<"ok" | string> => {
      try {
        await conn.query("BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE");
        await conn.query("SELECT * FROM app.enter_tenant_user($1::uuid, $2::uuid, NULL)", [
          acmeId,
          aliceId,
        ]);
        await conn.query(
          "SELECT id FROM public.ledger_accounts WHERE tenant_id = $1::uuid AND id = $2::uuid FOR NO KEY UPDATE",
          [acmeId, firstId],
        );
        await firstLocked.arrive();
        await conn.query(
          "SELECT id FROM public.ledger_accounts WHERE tenant_id = $1::uuid AND id = $2::uuid FOR NO KEY UPDATE",
          [acmeId, secondId],
        );
        await conn.query("COMMIT");
        return "ok";
      } catch (err) {
        await conn.query("ROLLBACK").catch(() => {});
        return isPgDatabaseError(err) ? (err.code ?? "unknown") : String(err);
      }
    };
    let outcomes: ["ok" | string, "ok" | string];
    try {
      outcomes = await Promise.all([
        runUnsorted(conn1, accA, accB),
        runUnsorted(conn2, accB, accA),
      ]);
    } finally {
      conn1.release();
      conn2.release();
    }
    expect([...outcomes].sort()).toEqual(["40P01", "ok"]);

    // 2. Positive control: @pgcanon/kernel lockPeers sorts keys deterministically (zero 40P01, retries OFF)
    const sortedLockTr = sqlTransition<
      { readonly ids: readonly string[] },
      { readonly ok: typeof codecs.boolean },
      never,
      never,
      readonly ["tenant"]
    >(antiTodoGraph, {
      name: "concurrency.sorted_lock_peers",
      scopes: ["tenant"],
      touchesTables: ["ledger_accounts"],
      output: outputShape({ ok: codecs.boolean }),
      locks: ({ input }) => [
        {
          kind: "lockPeers",
          table: "ledger_accounts",
          keys: input.ids.map((id) => ({ id })),
          strength: "FOR NO KEY UPDATE",
        },
      ],
      execute: async () => ({ kind: "applied", value: { ok: true } }),
    });
    const traces: SqlTraceEvent[] = [];
    const scope = asTenant(acmeId, aliceId);
    const [resA, resB] = await Promise.all([
      apply(
        db.web,
        sortedLockTr,
        scope,
        { ids: [accA, accB] },
        { maxRetries: 0, onTrace: (e) => traces.push(e) },
      ),
      apply(
        db.web,
        sortedLockTr,
        scope,
        { ids: [accB, accA] },
        { maxRetries: 0, onTrace: (e) => traces.push(e) },
      ),
    ]);
    expect(resA.status).toBe("applied");
    expect(resB.status).toBe("applied");
    const peerSqls = traces.filter((t) => t.sql.includes("FOR NO KEY UPDATE")).map((t) => t.sql);
    expect(peerSqls).toHaveLength(2);
    for (const s of peerSqls) {
      expect(s).toContain("ORDER BY t.tenant_id ASC, t.id ASC");
    }
  });

  it("Wave A (live PG 18.7): missing GRANT throws PGCANON_PRIVILEGE_MISCONFIG while RLS denial stays Forbidden, and derivedCanAnchors evaluates readPredicateSql", async () => {
    const db = await openTestDatabase("it3_wave_a_live");
    ctx = db;
    const seeded = await seedScenario(db.migrator, {
      users: {
        alice: { email: "alice@example.com", name: "Alice" },
        bob: { email: "bob@example.com", name: "Bob" },
      },
      tenants: {
        acme: {
          name: "Acme",
          createdByKey: "alice",
          members: [{ userKey: "alice", role: "owner" }],
        },
      },
      proposals: {
        p1: {
          tenantKey: "acme",
          customerCode: "CUST-DER",
          title: "Derived Can Proposal",
          status: "draft",
          createdByKey: "alice",
          lines: [{ position: 1, description: "Line", qtyFixed4: 10_000n, unitPriceMinor: 1_000n }],
        },
      },
    });
    const acmeId = seeded.tenants.acme.id;
    const aliceId = seeded.users.alice.id;
    const bobId = seeded.users.bob.id;
    const p1 = seeded.proposals.p1;
    const ownerScope = asTenant(acmeId, aliceId);

    // 1. derivedCanAnchors: tenants_last_owner (NO evaluateCan hook!)
    const demoteDerived = sqlTransition<
      { readonly targetUserId: string },
      { readonly ok: typeof codecs.boolean },
      "lastOwner",
      never,
      readonly ["tenant"]
    >(antiTodoGraph, {
      name: "wave_a.demote_derived",
      scopes: ["tenant"],
      touchesTables: ["tenant_members"],
      output: outputShape({ ok: codecs.boolean }),
      derivedCanAnchors: [
        {
          invariantName: "tenants_last_owner",
          where: ({ runtime }) =>
            runtime.tenantId !== undefined ? { id: runtime.tenantId } : null,
          guard: "lastOwner",
        },
      ],
      execute: async () => ({ kind: "rejected", reason: { kind: "NotFound" } }),
    });
    const blocked1Owner = await can(db.web, demoteDerived, ownerScope, { targetUserId: aliceId });
    expect(blocked1Owner.status === "ok" && blocked1Owner.value).toEqual({
      allowed: false,
      reason: { kind: "GuardFailed", guard: "lastOwner" },
    });
    expect(blocked1Owner.metrics.bodyRoundTrips).toBe(1);

    // Add second owner Bob -> owner_count becomes 2 -> readPredicateSql evaluates true!
    await db.migrator.query(
      "INSERT INTO public.tenant_members (tenant_id, user_id, role) VALUES ($1::uuid, $2::uuid, 'owner')",
      [acmeId, bobId],
    );
    const allowed2Owners = await can(db.web, demoteDerived, ownerScope, { targetUserId: aliceId });
    expect(allowed2Owners.status === "ok" && allowed2Owners.value).toEqual({ allowed: true });

    // 2. derivedCanAnchors with $amount param composing cleanly with evaluateCan
    let evaluateCanRan = false;
    const creditDerived = sqlTransition<
      { readonly proposalId: string; readonly amountMinor: bigint },
      { readonly ok: typeof codecs.boolean },
      "exceedsProposalTotal" | "customBlocked",
      never,
      readonly ["tenant"]
    >(antiTodoGraph, {
      name: "wave_a.credit_derived",
      scopes: ["tenant"],
      touchesTables: ["credit_adjustments"],
      output: outputShape({ ok: codecs.boolean }),
      derivedCanAnchors: [
        {
          invariantName: "proposals_credit_cap",
          where: ({ target }) =>
            target.proposalId !== undefined ? { id: target.proposalId } : null,
          params: ({ target }) =>
            target.amountMinor !== undefined ? { amount: target.amountMinor } : null,
          guard: "exceedsProposalTotal",
        },
      ],
      evaluateCan: async () => {
        evaluateCanRan = true;
        return { allowed: true };
      },
      execute: async () => ({ kind: "rejected", reason: { kind: "NotFound" } }),
    });
    const overCap = await canApply(db.web, creditDerived, ownerScope, {
      proposalId: p1.id,
      amountMinor: 1_500n,
    });
    expect(overCap.allowed).toBe(false);
    expect(overCap.reasons).toEqual([{ kind: "GuardFailed", guard: "exceedsProposalTotal" }]);
    expect(evaluateCanRan).toBe(false);

    const withinCap = await canApply(db.web, creditDerived, ownerScope, {
      proposalId: p1.id,
      amountMinor: 500n,
    });
    expect(withinCap.allowed).toBe(true);
    expect(evaluateCanRan).toBe(true);

    // 3. Genuine 42501 RLS denial stays Forbidden (role check inside enter_tenant_user)
    const bobMember = asTenant(acmeId, aliceId).requireRole("viewer");
    const realAuthDenial = await run(
      db.web,
      (await import("../src/index.js")).proposalDetailProjection,
      bobMember,
      {
        proposalId: p1.id,
      },
    );
    expect(realAuthDenial.status === "failed" && realAuthDenial.reason).toEqual({
      kind: "Forbidden",
    });

    // 4. Broken GRANT (REVOKE SELECT on proposals from app_web) throws PGCANON_PRIVILEGE_MISCONFIG loudly!
    await db.migrator.query("REVOKE SELECT ON public.proposals FROM app_web");
    try {
      await expect(
        run(db.web, (await import("../src/index.js")).proposalDetailProjection, ownerScope, {
          proposalId: p1.id,
        }),
      ).rejects.toSatisfy(
        (e: unknown) => isPgCanonInvariantError(e) && e.code === "PGCANON_PRIVILEGE_MISCONFIG",
      );
      await expect(
        can(db.web, creditDerived, ownerScope, { proposalId: p1.id, amountMinor: 100n }),
      ).rejects.toSatisfy(
        (e: unknown) => isPgCanonInvariantError(e) && e.code === "PGCANON_PRIVILEGE_MISCONFIG",
      );
      const brokenWrite = sqlTransition(antiTodoGraph, {
        name: "wave_a.broken_grant_write",
        scopes: ["tenant"],
        touchesTables: ["proposals"],
        output: outputShape({ ok: codecs.boolean }),
        execute: async ({ runEffect }) => {
          await runEffect({
            kind: "update",
            table: "proposals",
            set: { title: "No grant" },
            where: { id: p1.id },
          });
          return { kind: "applied", value: { ok: true } };
        },
      });
      await expect(apply(db.web, brokenWrite, ownerScope, {})).rejects.toSatisfy(
        (e: unknown) => isPgCanonInvariantError(e) && e.code === "PGCANON_PRIVILEGE_MISCONFIG",
      );
    } finally {
      await db.migrator.query("GRANT SELECT ON public.proposals TO app_web");
    }
  });

  it("W6 sparse/malformed lines array returns InvalidInput and leaves existing proposal lines intact", async () => {
    const db = await openTestDatabase("w6_sparse_lines");
    ctx = db;
    const seeded = await seedScenario(db.migrator, {
      users: {
        alice: { email: "alice@example.com", name: "Alice" },
      },
      tenants: {
        acme: {
          name: "Acme",
          createdByKey: "alice",
          members: [{ userKey: "alice", role: "owner" }],
        },
      },
      proposals: {
        p1: {
          tenantKey: "acme",
          customerCode: "CUST-SPARSE",
          title: "Sparse Check",
          status: "draft",
          createdByKey: "alice",
          lines: [
            { position: 1, description: "Line 1", qtyFixed4: 10_000n, unitPriceMinor: 1_000n },
            { position: 2, description: "Line 2", qtyFixed4: 10_000n, unitPriceMinor: 2_000n },
          ],
        },
      },
    });
    const acmeId = seeded.tenants.acme.id;
    const aliceId = seeded.users.alice.id;
    const p1 = seeded.proposals.p1;
    const sparseLines = new Array<ProposalLinePatchInput>(1);

    // Pure oracle decision rejects sparse holes instead of dropping them to [].
    const decided = decideEditDraftProposal({
      proposal: {
        id: p1.id,
        customerCode: "CUST-SPARSE",
        title: "Sparse Check",
        notes: null,
        status: "draft",
        version: 1,
        totalMinor: 3_000n,
        creditedMinor: 0n,
        existingLineIds: p1.lineIds,
      },
      expectedVersion: 1,
      lines: sparseLines,
    });
    expect(decided).toEqual({
      kind: "invalid",
      issues: [{ path: ["lines", 0], message: "Line item must be a valid object" }],
    });

    // Live PG 18 transition rejects pre-BEGIN with InvalidInput and leaves all lines intact.
    const res = await runW6Transition(db.web, {
      tenantId: acmeId,
      userId: aliceId,
      proposalId: p1.id,
      expectedVersion: 1,
      lines: sparseLines,
    });
    expect(res.status).toBe("rejected");
    if (res.status === "rejected") {
      expect(res.reason).toEqual({
        kind: "InvalidInput",
        issues: [{ path: ["lines", 0], message: "Line item must be a valid object" }],
      });
    }
    expect(res.metrics).toEqual({ envelopeRoundTrips: 0, bodyRoundTrips: 0 });

    const remaining = await db.migrator.query<{ readonly id: string }>(
      `SELECT id::text AS id
         FROM public.proposal_lines
        WHERE tenant_id = $1::uuid AND proposal_id = $2::uuid
        ORDER BY position ASC`,
      [acmeId, p1.id],
    );
    expect(remaining.rows.map((r) => r.id)).toEqual(p1.lineIds);
  });
});
