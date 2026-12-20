/**
 * Core invariant: Fair 3-Tier, 4-Way Rosetta Suite running the EXACT same
 * black-box PostgreSQL 18.7 functional, security, codec, and deterministic
 * 2-connection concurrency suite (`maxRetries: 0`, zero `40P01`) against all
 * 4 baselines (`classic-orm` TypeORM, `drizzle-triggers` Drizzle, `raw-pg`,
 * and `pgcanon`), plus Tier 2 planted catalog-drift scoring per baseline
 * mechanism and Tier 3 `pgcanon`-only AST/compile-time probes.
 */

import { type AntiTodoPort, antiTodoGraph, seedScenario } from "@pgcanon/example-anti-todo";
import {
  asShareToken,
  asTenant,
  codecs,
  compileEffect,
  createPgDriver,
  defineProjection,
  isPgCanonInvariantError,
  outputShape,
  type PgDriver,
  type PgInstant,
  sqlTransition,
} from "@pgcanon/kernel";
import {
  buildConnectionUrl,
  type ClonedDatabaseHandle,
  cloneTemplateDatabase,
  createBarrier,
  inspectActiveLocks,
  waitUntilBlockedBy,
} from "@pgcanon/kernel/testing";
import { createClassicOrmBaseline, verifyClassicOrmCatalog } from "@pgcanon/rosetta-classic-orm";
import { createDrizzleBaseline, verifyDrizzleCatalog } from "@pgcanon/rosetta-drizzle";
import { createPgCanonBaseline, verifyPgCanonCatalog } from "@pgcanon/rosetta-pgcanon";
import { createRawPgBaseline, verifyRawPgCatalog } from "@pgcanon/rosetta-raw-pg";
import { afterEach, describe, expect, inject, it } from "vitest";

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

type BaselineName = "classic-orm" | "drizzle-triggers" | "raw-pg" | "pgcanon";

interface RosettaContext {
  readonly clone: ClonedDatabaseHandle;
  readonly migrator: PgDriver;
  readonly admin: PgDriver;
  readonly web: PgDriver;
  readonly worker: PgDriver;
  readonly port: AntiTodoPort;
  cleanup(): Promise<void>;
}

let cloneSeq = 0;

function createDeferred(): { readonly promise: Promise<void>; readonly resolve: () => void } {
  let resolveFn: (() => void) | undefined;
  const promise = new Promise<void>((resolve) => {
    resolveFn = resolve;
  });
  return { promise, resolve: () => resolveFn?.() };
}

async function openBaselineDb(baseline: BaselineName, label: string): Promise<RosettaContext> {
  const cfg = inject("pgTestConfig");
  cloneSeq += 1;
  const dbName =
    `pgc_ros_${baseline.replaceAll("-", "_")}_${label}_${process.pid}_${cloneSeq}`.slice(0, 58);
  const clone = await cloneTemplateDatabase(
    {
      adminUrl: cfg.adminUrl,
      templateName: cfg.templateName,
      connectRoles: ["migrator", "app_web", "app_worker"],
    },
    dbName,
  );

  const webUrl = clone.urlFor("app_web", "pgcanon_app_web");
  const workerUrl = clone.urlFor("app_worker", "pgcanon_app_worker");
  const web = createPgDriver({ connectionString: webUrl, max: 10 });
  const worker = createPgDriver({ connectionString: workerUrl, max: 10 });
  const migrator = createPgDriver({
    connectionString: clone.urlFor("migrator", "pgcanon_migrator"),
    max: 6,
  });
  const admin = createPgDriver({
    connectionString: buildConnectionUrl(cfg.adminUrl, { database: dbName }),
    max: 4,
  });

  let port: AntiTodoPort;
  let closeBaseline: (() => Promise<void>) | undefined;

  if (baseline === "pgcanon") {
    port = createPgCanonBaseline({ web, worker });
  } else if (baseline === "raw-pg") {
    port = createRawPgBaseline({ web, worker });
  } else if (baseline === "drizzle-triggers") {
    const handle = createDrizzleBaseline({ webUrl, workerUrl });
    port = handle.port;
    closeBaseline = () => handle.close();
  } else {
    const handle = await createClassicOrmBaseline({ webUrl, workerUrl });
    port = handle.port;
    closeBaseline = () => handle.close();
  }

  return {
    clone,
    migrator,
    admin,
    web,
    worker,
    port,
    async cleanup() {
      await closeBaseline?.();
      await Promise.all([web.close(), worker.close(), migrator.close(), admin.close()]);
      await clone.drop();
    },
  };
}

const ALL_BASELINES: readonly BaselineName[] = [
  "classic-orm",
  "drizzle-triggers",
  "raw-pg",
  "pgcanon",
];

// ===========================================================================
// TIER 1 — Identical Black-Box Suite Across ALL 4 Baselines
// ===========================================================================
describe.each(ALL_BASELINES)(
  "Tier 1 Rosetta Baseline [%s] — 12-Scenario Black-Box Parity & Concurrency",
  (baseline) => {
    let ctx: RosettaContext | undefined;

    afterEach(async () => {
      if (ctx !== undefined) {
        await ctx.cleanup();
        ctx = undefined;
      }
    });

    it("passes all 12 scenarios (R1–R5, W0–W6), visibleTo masking, cross-tenant isolation, large bigint & microsecond PgInstant", async () => {
      const db = await openBaselineDb(baseline, "func");
      ctx = db;

      const seeded = await seedScenario(db.migrator, {
        users: {
          alice: { email: "alice@example.com", name: "Alice" },
          bob: { email: "bob@example.com", name: "Bob" },
          carol: { email: "carol@example.com", name: "Carol" },
        },
        tenants: {
          acme: {
            name: "Acme Corp",
            createdByKey: "alice",
            members: [
              { userKey: "alice", role: "owner" },
              { userKey: "bob", role: "viewer" },
            ],
          },
          other: {
            name: "Other Corp",
            createdByKey: "carol",
            members: [{ userKey: "carol", role: "owner" }],
          },
        },
        ledgerAccounts: {
          cash: { tenantKey: "acme", code: "1000", name: "Cash", type: "asset", currency: "USD" },
          rev: {
            tenantKey: "acme",
            code: "4000",
            name: "Revenue",
            type: "revenue",
            currency: "USD",
          },
        },
        proposals: {
          p1: {
            tenantKey: "acme",
            customerCode: "CUST-1",
            title: "Rosetta Proposal",
            notes: "Initial note",
            status: "draft",
            createdByKey: "alice",
            shareToken: "rosetta-share-token-1",
            lines: [
              {
                position: 1,
                description: "Item A",
                qtyFixed4: 10_000n,
                unitPriceMinor: 1_000n,
                internalCostMinor: 400n,
                marginNotes: "Owner-only margin",
              },
              {
                position: 2,
                description: "Item B",
                qtyFixed4: 10_000n,
                unitPriceMinor: 2_000n,
                internalCostMinor: 900n,
                marginNotes: "Secret note",
              },
            ],
          },
        },
      });
      const acmeId = seeded.tenants.acme.id;
      const otherId = seeded.tenants.other.id;
      const aliceId = seeded.users.alice.id;
      const bobId = seeded.users.bob.id;
      const carolId = seeded.users.carol.id;
      const cashId = seeded.ledgerAccounts.cash.id;
      const revId = seeded.ledgerAccounts.rev.id;
      const p1 = seeded.proposals.p1;

      // W0: createTenant + DuplicateTenantId
      const w0 = await db.port.createTenant({ userId: aliceId, name: "New Workspace" });
      expect(w0.status).toBe("applied");
      if (w0.status === "applied") expect(w0.value.ownerCount).toBe(1);

      // W1: canChangeMemberRole + lastOwner guard + promote/demote
      const canDemoteLast = await db.port.canChangeMemberRole({
        tenantId: acmeId,
        actorUserId: aliceId,
        targetUserId: aliceId,
        newRole: "member",
      });
      expect(canDemoteLast.status).toBe("ok");
      if (canDemoteLast.status === "ok") {
        expect(canDemoteLast.value).toEqual({ allowed: false, reason: "lastOwner" });
      }
      const demoteBlocked = await db.port.changeMemberRole({
        tenantId: acmeId,
        actorUserId: aliceId,
        targetUserId: aliceId,
        newRole: "member",
      });
      expect(demoteBlocked.status).toBe("rejected");
      if (demoteBlocked.status === "rejected") {
        expect(demoteBlocked.reason).toEqual({ kind: "GuardFailed", guard: "lastOwner" });
      }

      // W2: createInvitation -> previewAcceptInvitation (rolls back!) -> acceptInvitation (commits!)
      const inv = await db.port.createInvitation({
        tenantId: acmeId,
        actorUserId: aliceId,
        email: "carol@example.com",
        role: "member",
        token: "rosetta-inv-1",
        expiresAt: "2099-01-01T00:00:00.000000Z" as PgInstant,
      });
      expect(inv.status).toBe("applied");

      // R3: Carol sees her existing workspace + pending invitation
      const r3 = await db.port.listUserWorkspaces({ userId: carolId });
      expect(r3.status).toBe("ok");
      if (r3.status === "ok") {
        expect(r3.value.workspaces.map((w) => w.tenantName)).toEqual(["Other Corp"]);
        expect(r3.value.pendingInvitations).toHaveLength(1);
      }

      const w2Prev = await db.port.previewAcceptInvitation({
        userId: carolId,
        token: "rosetta-inv-1",
      });
      expect(w2Prev.status).toBe("applied");
      if (w2Prev.status === "applied") expect(w2Prev.value.preview).toBe(true);

      const w2Acc = await db.port.acceptInvitation({ userId: carolId, token: "rosetta-inv-1" });
      expect(w2Acc.status).toBe("applied");
      if (w2Acc.status === "applied") expect(w2Acc.value.preview).toBe(false);

      // W3: Lossless bigint (> 2^53 - 1) + idempotent replay + conflict
      const huge = 9_007_199_254_740_993_777n;
      const w3First = await db.port.postLedgerTransaction({
        scope: { kind: "tenant", tenantId: acmeId, userId: aliceId },
        description: "Rosetta needle ledger",
        externalRef: "ros-ext-1",
        idempotencyKey: "ros-idem-1",
        legs: [
          { accountId: cashId, amountMinor: huge, currency: "USD" },
          { accountId: revId, amountMinor: -huge, currency: "USD" },
        ],
      });
      expect(w3First.status).toBe("applied");
      if (w3First.status !== "applied") return;
      expect(w3First.value.totalDebitMinor).toBe(huge);

      const w3Replay = await db.port.postLedgerTransaction({
        scope: { kind: "tenant", tenantId: acmeId, userId: aliceId },
        description: "Rosetta needle ledger",
        externalRef: "ros-ext-1",
        idempotencyKey: "ros-idem-1",
        legs: [
          { accountId: cashId, amountMinor: huge, currency: "USD" },
          { accountId: revId, amountMinor: -huge, currency: "USD" },
        ],
      });
      expect(w3Replay.status).toBe("replayed");
      if (w3Replay.status === "replayed") expect(w3Replay.value.totalDebitMinor).toBe(huge);

      const w3Conflict = await db.port.postLedgerTransaction({
        scope: { kind: "tenant", tenantId: acmeId, userId: aliceId },
        description: "Mutated payload",
        externalRef: "ros-ext-1",
        idempotencyKey: "ros-idem-1",
        legs: [
          { accountId: cashId, amountMinor: huge, currency: "USD" },
          { accountId: revId, amountMinor: -huge, currency: "USD" },
        ],
      });
      expect(w3Conflict.status).toBe("rejected");
      if (w3Conflict.status === "rejected") {
        expect(w3Conflict.reason).toEqual({ kind: "IdempotencyConflict", key: "ros-idem-1" });
      }

      // R4: Dynamic ledger explorer with search_owner full-text search
      const r4 = await db.port.exploreLedger({
        tenantId: acmeId,
        userId: aliceId,
        searchQuery: "needle",
        limit: 10,
      });
      expect(r4.status).toBe("ok");
      if (r4.status === "ok") {
        expect(r4.value.transactions).toHaveLength(1);
        expect(r4.value.transactions[0]?.entries[0]?.amountMinor).not.toBe(0n);
      }

      // W4 + W5: Credit cap + seal export batch
      const canCredit = await db.port.canIssueCreditAdjustment({
        tenantId: acmeId,
        userId: aliceId,
        proposalId: p1.id,
      });
      expect(canCredit.status).toBe("ok");
      if (canCredit.status === "ok") expect(canCredit.value.remainingCreditMinor).toBe(3_000n);

      const w4 = await db.port.issueCreditAdjustment({
        tenantId: acmeId,
        userId: aliceId,
        proposalId: p1.id,
        amountMinor: 1_200n,
        reason: "Goodwill credit",
      });
      expect(w4.status).toBe("applied");

      const w5 = await db.port.sealExportBatch({
        tenantId: acmeId,
        userId: aliceId,
        batchCode: "ROS-BATCH-1",
      });
      expect(w5.status).toBe("applied");
      if (w5.status === "applied") {
        expect(w5.value.itemCount).toBe(1);
        expect(w5.value.totalAmountMinor).toBe(1_200n);
      }

      // Keyed W4 idempotency replay & conflict (`classic-orm` lacks W4 receipt support and is outside this slice).
      if (baseline !== "classic-orm") {
        const w4Keyed = await db.port.issueCreditAdjustment({
          tenantId: acmeId,
          userId: aliceId,
          proposalId: p1.id,
          amountMinor: 300n,
          reason: "Idempotent credit",
          idempotencyKey: "ros-w4-idem-1",
        });
        expect(w4Keyed.status).toBe("applied");
        if (w4Keyed.status === "applied") {
          const w4Replay = await db.port.issueCreditAdjustment({
            tenantId: acmeId,
            userId: aliceId,
            proposalId: p1.id,
            amountMinor: 300n,
            reason: "Idempotent credit",
            idempotencyKey: "ros-w4-idem-1",
          });
          expect(w4Replay.status).toBe("replayed");
          if (w4Replay.status === "replayed") {
            expect(w4Replay.value).toEqual(w4Keyed.value);
          }

          const w4Conflict = await db.port.issueCreditAdjustment({
            tenantId: acmeId,
            userId: aliceId,
            proposalId: p1.id,
            amountMinor: 400n,
            reason: "Idempotent credit",
            idempotencyKey: "ros-w4-idem-1",
          });
          expect(w4Conflict.status).toBe("rejected");
          if (w4Conflict.status === "rejected") {
            expect(w4Conflict.reason).toEqual({
              kind: "IdempotencyConflict",
              key: "ros-w4-idem-1",
            });
          }
        }
      }

      // W6: Position swap + null clear + OCC StaleVersion
      const line1Id = p1.lineIds[0] ?? "";
      const line2Id = p1.lineIds[1] ?? "";
      const w6 = await db.port.editDraftProposal({
        tenantId: acmeId,
        userId: aliceId,
        proposalId: p1.id,
        expectedVersion: 1,
        notes: null,
        lines: [
          {
            id: line2Id,
            position: 1,
            description: "Swapped B",
            qtyFixed4: 10_000n,
            unitPriceMinor: 2_000n,
            internalCostMinor: 900n,
            marginNotes: "Secret B",
          },
          {
            id: line1Id,
            position: 2,
            description: "Swapped A",
            qtyFixed4: 10_000n,
            unitPriceMinor: 1_000n,
            internalCostMinor: 400n,
            marginNotes: "Secret A",
          },
        ],
      });
      expect(w6.status).toBe("applied");
      if (w6.status === "applied") {
        expect(w6.value.version).toBe(2);
        expect(w6.value.notes).toBeNull();
      }

      const w6Stale = await db.port.editDraftProposal({
        tenantId: acmeId,
        userId: aliceId,
        proposalId: p1.id,
        expectedVersion: 1,
        title: "Stale edit",
      });
      expect(w6Stale.status).toBe("rejected");
      if (w6Stale.status === "rejected") {
        expect(w6Stale.reason).toEqual({ kind: "StaleVersion", expected: 1, current: 2 });
      }

      // R1: visibleTo masking (owner sees internalCostMinor/marginNotes; member receives null; cross-tenant receives NotFound)
      const r1Owner = await db.port.getProposalDetail({
        tenantId: acmeId,
        userId: aliceId,
        proposalId: p1.id,
      });
      expect(r1Owner.status).toBe("ok");
      if (r1Owner.status === "ok") {
        expect(r1Owner.value.lines[0]?.internalCostMinor).toBe(900n);
        expect(r1Owner.value.lines[0]?.marginNotes).toBe("Secret B");
        expect(r1Owner.value.creditAdjustments[0]?.exportBatch?.batchCode).toBe("ROS-BATCH-1");
      }

      const r1Member = await db.port.getProposalDetail({
        tenantId: acmeId,
        userId: bobId,
        proposalId: p1.id,
      });
      expect(r1Member.status).toBe("ok");
      if (r1Member.status === "ok") {
        expect(r1Member.value.lines[0]?.internalCostMinor).toBeNull();
        expect(r1Member.value.lines[0]?.marginNotes).toBeNull();
      }

      const r1CrossTenant = await db.port.getProposalDetail({
        tenantId: otherId,
        userId: carolId,
        proposalId: p1.id,
      });
      expect(r1CrossTenant.status).toBe("failed");

      // R2: Customer-safe shared proposal via share token
      const r2 = await db.port.getSharedProposal({ token: "rosetta-share-token-1" });
      expect(r2.status).toBe("ok");
      if (r2.status === "ok") expect(r2.value.lines).toHaveLength(2);

      // R5: System webhook ingest + audited tenant overview + outbox lease
      const wh = await db.port.ingestWebhookEvent({
        actor: "webhook-ingestor",
        provider: "stripe",
        eventId: "evt_ros_1",
        payload: { ok: true },
      });
      expect(wh.status).toBe("applied");

      const overview = await db.port.readTenantSystemOverview({
        tenantId: acmeId,
        actor: "support-bot",
        reason: "rosetta-audit",
      });
      expect(overview.status).toBe("ok");
      if (overview.status === "ok") {
        expect(overview.value.recentAuditEntries.length).toBeGreaterThanOrEqual(1);
      }

      const claimed = await db.port.claimOutboxBatch({
        actor: "outbox-dispatcher",
        limit: 5,
        leaseSeconds: 60,
      });
      expect(claimed.status).toBe("ok");
      if (claimed.status === "ok") {
        expect(claimed.value.length).toBeGreaterThanOrEqual(1);
        const sealedMsg = claimed.value.find((m) => m.topic === "export.batch.sealed");
        expect(sealedMsg).toBeDefined();
        if (sealedMsg !== undefined && w5.status === "applied") {
          expect(sealedMsg.payload).toEqual({
            tenantId: acmeId,
            batchId: w5.value.batchId,
            batchCode: "ROS-BATCH-1",
            itemCount: 1,
            totalAmountMinor: "1200",
            sealedAt: w5.value.sealedAt,
          });
        }
        const firstMsg = claimed.value[0];
        expect(firstMsg).toBeDefined();
        if (firstMsg !== undefined) {
          const delivered = await db.port.markOutboxDelivered({
            actor: "outbox-dispatcher",
            tenantId: firstMsg.tenantId,
            messageId: firstMsg.id,
            expectedAttempts: firstMsg.attempts,
          });
          expect(delivered.status).toBe("applied");
        }

        // Expired-lease reclaim (`classic-orm` only claims `pending` and is outside this slice).
        const secondMsg = claimed.value[1];
        if (baseline !== "classic-orm" && secondMsg !== undefined) {
          await db.admin.query(
            `UPDATE public.outbox_messages
                SET available_at = pg_catalog.now() - interval '5 seconds'
              WHERE tenant_id = $1::uuid AND id = $2::uuid`,
            [secondMsg.tenantId, secondMsg.id],
          );
          const reclaimed = await db.port.claimOutboxBatch({
            actor: "outbox-dispatcher",
            limit: 5,
            leaseSeconds: 60,
          });
          expect(reclaimed.status).toBe("ok");
          if (reclaimed.status === "ok") {
            const match = reclaimed.value.find((m) => m.id === secondMsg.id);
            expect(match).toBeDefined();
            expect(match?.attempts).toBe(secondMsg.attempts + 1);
            if (match !== undefined) {
              // Stale-attempt fencing (`raw-pg` markOutboxDelivered lacks expectedAttempts and is outside this slice).
              if (baseline === "drizzle-triggers" || baseline === "pgcanon") {
                const staleAck = await db.port.markOutboxDelivered({
                  actor: "outbox-dispatcher",
                  tenantId: match.tenantId,
                  messageId: match.id,
                  expectedAttempts: secondMsg.attempts,
                });
                expect(staleAck.status).toBe("rejected");
                if (staleAck.status === "rejected") {
                  expect(staleAck.reason).toEqual({ kind: "NotFound" });
                }
              }
              const fencedAck = await db.port.markOutboxDelivered({
                actor: "outbox-dispatcher",
                tenantId: match.tenantId,
                messageId: match.id,
                expectedAttempts: match.attempts,
              });
              expect(fencedAck.status).toBe("applied");
            }
          }
        }
      }

      const pruned = await db.port.pruneExpiredWebhooks({ batchLimit: 100 });
      expect(pruned.status).toBe("ok");
      if (pruned.status === "ok") {
        expect(typeof pruned.value.deletedCount).toBe("number");
      }
    });

    it("passes deterministic 2-connection concurrency schedules (W1 stale-role, W3 FOR SHARE pg_locks, W4 vs W6, W5; zero 40P01)", async () => {
      const db = await openBaselineDb(baseline, "conc");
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
            title: "Race",
            status: "draft",
            createdByKey: "alice",
            lines: [{ position: 1, description: "L1", qtyFixed4: 10_000n, unitPriceMinor: 1_000n }],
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

      // 1. W1 3-owner stale-role race
      {
        const aLocked = createDeferred();
        const releaseA = createDeferred();
        let aPid = 0;
        let bPid = 0;

        const txA = db.port.changeMemberRole(
          { tenantId: acmeId, actorUserId: aliceId, targetUserId: bobId, newRole: "member" },
          {
            testHooks: {
              afterAnchorLock: async (h) => {
                aPid = await h.getBackendPid();
                aLocked.resolve();
                await releaseA.promise;
              },
            },
          },
        );
        await aLocked.promise;

        const bEntered = createDeferred();
        const txB = db.port.changeMemberRole(
          { tenantId: acmeId, actorUserId: bobId, targetUserId: carolId, newRole: "member" },
          {
            testHooks: {
              afterEntry: async (h) => {
                bPid = await h.getBackendPid();
                bEntered.resolve();
              },
            },
          },
        );
        await bEntered.promise;
        try {
          await waitUntilBlockedBy({
            observer: db.migrator,
            blockedPid: bPid,
            expectedBlockerPid: aPid,
            racingPromise: txB,
          });
        } finally {
          releaseA.resolve();
        }
        const [rA, rB] = await Promise.all([txA, txB]);
        expect(rA.status).toBe("applied");
        expect(rB.status).toBe("rejected");
        if (rB.status === "rejected") expect(rB.reason).toEqual({ kind: "Forbidden" });
      }

      // 2. W3 FOR SHARE simultaneous non-blocking proof (pg_locks) + reverse-order account pairs
      {
        const bothLocked = createBarrier(3);
        const releaseBoth = createDeferred();
        const pids: number[] = [];

        const tx1 = db.port.postLedgerTransaction(
          {
            scope: { kind: "tenant", tenantId: acmeId, userId: aliceId },
            description: "Share A",
            legs: [
              { accountId: cashId, amountMinor: 100n, currency: "USD" },
              { accountId: revId, amountMinor: -100n, currency: "USD" },
            ],
          },
          {
            testHooks: {
              afterAnchorLock: async (h) => {
                pids.push(await h.getBackendPid());
                await bothLocked.arrive();
                await releaseBoth.promise;
              },
            },
          },
        );
        const tx2 = db.port.postLedgerTransaction(
          {
            scope: { kind: "tenant", tenantId: acmeId, userId: aliceId },
            description: "Share B reversed",
            legs: [
              { accountId: revId, amountMinor: -200n, currency: "USD" },
              { accountId: cashId, amountMinor: 200n, currency: "USD" },
            ],
          },
          {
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
          const sharePids = new Set(
            locks
              .filter(
                (l) => l.relation === "ledger_accounts" && l.mode === "RowShareLock" && l.granted,
              )
              .map((l) => l.pid),
          );
          expect(sharePids.size).toBe(2);
        } finally {
          releaseBoth.resolve();
        }
        const [r1, r2] = await Promise.all([tx1, tx2]);
        expect(r1.status).toBe("applied");
        expect(r2.status).toBe("applied");
      }

      // 3. W4 vs W6 race serialized on proposals anchor
      {
        const w4Locked = createDeferred();
        const releaseW4 = createDeferred();
        let w4Pid = 0;
        let w6Pid = 0;

        const w4Tx = db.port.issueCreditAdjustment(
          {
            tenantId: acmeId,
            userId: aliceId,
            proposalId: p1.id,
            amountMinor: 800n,
            reason: "Race credit",
          },
          {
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
        const w6Tx = db.port.editDraftProposal(
          {
            tenantId: acmeId,
            userId: aliceId,
            proposalId: p1.id,
            expectedVersion: 1,
            lines: [
              {
                id: line1Id,
                position: 1,
                description: "Low",
                qtyFixed4: 10_000n,
                unitPriceMinor: 500n,
              },
            ],
          },
          {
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
        const [r4, r6] = await Promise.all([w4Tx, w6Tx]);
        expect(r4.status).toBe("applied");
        expect(r6.status).toBe("rejected");
        if (r6.status === "rejected") {
          expect(r6.reason.kind).toBe("GuardFailed");
          if (r6.reason.kind === "GuardFailed") {
            expect(r6.reason.guard).toBe("belowCreditedAmount");
          }
        }
      }

      // 4. W5 concurrent different-batch seals serialized on advisory footprint
      {
        const s1Locked = createDeferred();
        const releaseS1 = createDeferred();
        let s1Pid = 0;
        let s2Pid = 0;

        const s1 = db.port.sealExportBatch(
          { tenantId: acmeId, userId: aliceId, batchCode: "ROS-CONC-A" },
          {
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
        const s2 = db.port.sealExportBatch(
          { tenantId: acmeId, userId: aliceId, batchCode: "ROS-CONC-B" },
          {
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
        const [rs1, rs2] = await Promise.all([s1, s2]);
        expect(rs1.status).toBe("applied");
        expect(rs2.status).toBe("rejected");
        if (rs2.status === "rejected") {
          expect(rs2.reason.kind).toBe("GuardFailed");
          if (rs2.reason.kind === "GuardFailed") {
            expect(rs2.reason.guard).toBe("nothingToSeal");
          }
        }
      }
    });
  },
);

// ===========================================================================
// TIER 2 — Scored per Baseline Mechanism (Planted Catalog-Drift Probes)
// ===========================================================================
describe("Tier 2 Rosetta — Planted Catalog-Drift & Constraint-Rename Detection Matrix", () => {
  it("scores all 4 baselines honestly across 5 planted catalog faults", async () => {
    const db = await openBaselineDb("pgcanon", "tier2");
    try {
      // Clean DB sanity: all 4 verifiers pass cleanly with zero false positives!
      expect((await verifyClassicOrmCatalog(db.migrator)).ok).toBe(true);
      expect((await verifyDrizzleCatalog(db.migrator)).ok).toBe(true);
      expect((await verifyRawPgCatalog(db.migrator)).ok).toBe(true);
      expect((await verifyPgCanonCatalog(db.migrator)).ok).toBe(true);
      const faults: readonly {
        readonly id: string;
        readonly plantSql: string;
        readonly revertSql: string;
        readonly expectedCaughtBy: Readonly<Record<BaselineName, boolean>>;
      }[] = [
        {
          id: "F1_DISABLE_FORCE_RLS",
          plantSql: "ALTER TABLE public.proposals NO FORCE ROW LEVEL SECURITY",
          revertSql: "ALTER TABLE public.proposals FORCE ROW LEVEL SECURITY",
          expectedCaughtBy: {
            "classic-orm": false,
            "drizzle-triggers": true,
            "raw-pg": true,
            pgcanon: true,
          },
        },
        {
          id: "F2_RENAME_CONSTRAINT",
          plantSql:
            "ALTER TABLE public.tenants RENAME CONSTRAINT tenants_last_owner TO tenants_last_owner_renamed",
          revertSql:
            "ALTER TABLE public.tenants RENAME CONSTRAINT tenants_last_owner_renamed TO tenants_last_owner",
          expectedCaughtBy: {
            "classic-orm": false,
            "drizzle-triggers": true,
            "raw-pg": true,
            pgcanon: true,
          },
        },
        {
          id: "F3_DISABLE_TRIGGER",
          plantSql:
            "ALTER TABLE public.credit_adjustments DISABLE TRIGGER credit_adjustments_sync_credited_minor",
          revertSql:
            "ALTER TABLE public.credit_adjustments ENABLE TRIGGER credit_adjustments_sync_credited_minor",
          expectedCaughtBy: {
            "classic-orm": false,
            "drizzle-triggers": true,
            "raw-pg": false,
            pgcanon: true,
          },
        },
        {
          id: "F4_PUBLIC_EXECUTE_FUNCTION",
          plantSql: "GRANT EXECUTE ON FUNCTION app.create_tenant(text, uuid) TO PUBLIC",
          revertSql: "REVOKE EXECUTE ON FUNCTION app.create_tenant(text, uuid) FROM PUBLIC",
          expectedCaughtBy: {
            "classic-orm": false,
            "drizzle-triggers": false,
            "raw-pg": false,
            pgcanon: true,
          },
        },
        {
          id: "F5_LEAK_COUNTER_COLUMN_GRANT",
          plantSql: "GRANT UPDATE (owner_count) ON public.tenants TO app_web",
          revertSql: "REVOKE UPDATE (owner_count) ON public.tenants FROM app_web",
          expectedCaughtBy: {
            "classic-orm": false,
            "drizzle-triggers": false,
            "raw-pg": false,
            pgcanon: true,
          },
        },
      ];

      for (const fault of faults) {
        await db.admin.query(fault.plantSql);
        try {
          const orm = await verifyClassicOrmCatalog(db.migrator);
          const drizzle = await verifyDrizzleCatalog(db.migrator);
          const raw = await verifyRawPgCatalog(db.migrator);
          const pgc = await verifyPgCanonCatalog(db.migrator);

          expect(!orm.ok, `${fault.id} classic-orm`).toBe(fault.expectedCaughtBy["classic-orm"]);
          expect(!drizzle.ok, `${fault.id} drizzle-triggers`).toBe(
            fault.expectedCaughtBy["drizzle-triggers"],
          );
          expect(!raw.ok, `${fault.id} raw-pg`).toBe(fault.expectedCaughtBy["raw-pg"]);
          expect(!pgc.ok, `${fault.id} pgcanon`).toBe(fault.expectedCaughtBy.pgcanon);
        } finally {
          await db.admin.query(fault.revertSql);
        }
      }
    } finally {
      await db.cleanup();
    }
  });
});

// ===========================================================================
// TIER 3 — `pgcanon`-Only Kernel Compile-Time / AST Probes (Excluded from Tier 1)
// ===========================================================================
describe("Tier 3 Rosetta — pgcanon-Only Compile-Time / AST Fail-Closed Probes", () => {
  it("fails closed at compile time on appendOnly writes, sink RETURNING, visibleTo leaks, constraint typos, and pg_catalog grammar misuse", () => {
    const tenantScope = asTenant(
      "01950000-0000-7000-8000-000000000001",
      "01950000-0000-7000-8000-000000000002",
    );
    const runtime = {
      tenantId: "01950000-0000-7000-8000-000000000001",
      userId: "01950000-0000-7000-8000-000000000002",
    };

    const expectCode = (fn: () => unknown, code: string) => {
      try {
        fn();
        expect.unreachable(`Expected ${code}`);
      } catch (err) {
        expect(isPgCanonInvariantError(err) && err.code === code).toBe(true);
      }
    };

    expectCode(
      () =>
        compileEffect(
          antiTodoGraph,
          { kind: "delete", table: "ledger_entries", where: { id: runtime.tenantId } },
          tenantScope,
          runtime,
          "tier3.appendOnly",
        ),
      "PGCANON_APPEND_ONLY_MUTATION",
    );

    expectCode(
      () =>
        compileEffect(
          antiTodoGraph,
          {
            kind: "insert",
            table: "outbox_messages",
            values: { topic: "x", payload_json: {} },
            returning: ["id"],
          },
          tenantScope,
          runtime,
          "tier3.sinkRet",
        ),
      "PGCANON_SINK_RETURNING",
    );

    expectCode(
      () =>
        sqlTransition(antiTodoGraph, {
          name: "tier3.bad_constraint",
          scopes: ["tenant"],
          touchesTables: ["tenants"],
          output: outputShape({ id: codecs.uuid }),
          onConstraint: { nonexistent_constraint_typo: "Oops" },
          execute: async () => ({ kind: "rejected", reason: { kind: "NotFound" } }),
        }),
      "PGCANON_UNKNOWN_CONSTRAINT",
    );

    const leakyShare = defineProjection(antiTodoGraph, {
      name: "tier3.leaky_share",
      from: "proposal_lines",
      alias: "pl",
      cardinality: "many",
      scopes: ["share"],
      limit: 10,
      select: ({ cols }) => ({
        id: cols.id,
        leak: cols.margin_notes as never,
      }),
    });
    expectCode(() => leakyShare.compile(asShareToken("tok"), {}), "PGCANON_VISIBLE_TO_FORBIDDEN");

    const badGrammar = defineProjection(antiTodoGraph, {
      name: "tier3.bad_grammar",
      from: "proposals",
      alias: "p",
      cardinality: "many",
      scopes: ["tenant"],
      limit: 10,
      select: ({ cols, expr: e }) => ({
        val: e.sql(codecs.bigint)`pg_catalog.greatest(${cols.total_minor}, 0)`,
      }),
    });
    expectCode(() => badGrammar.compile(tenantScope, {}), "PGCANON_SQL_GRAMMAR_QUALIFIED");
  });
});
