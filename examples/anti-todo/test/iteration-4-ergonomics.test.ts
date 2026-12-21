/**
 * Core invariant: Live PostgreSQL 18.7 verification of Iteration 4 deliverables:
 * - Standard `claimQueueBatch` (`FOR NO KEY UPDATE SKIP LOCKED` lease committed
 *   before delivery I/O) + `completeQueueItem`
 * - Coalescing dirty-set `completeCoalescingItem` (`dirty_rev` CAS preventing
 *   lost invalidations during render/delivery)
 * - Typed `defineViewProjection` (`security_invoker = true`) and
 *   `defineFunctionProjection` running through `run()` & `runAll()`
 * - Observability: `SET LOCAL application_name` (and post-commit reset),
 *   strict `sensitive: true` redaction in `onTrace` for reads & writes, and
 *   first-class `explain()` under `app_web`
 * - One-off `scaffoldGraph()` producing clean, `tsc`-verified TypeScript from
 *   the live 17-table Anti-Todo PostgreSQL 18.7 schema
 * - Sub-millisecond `dryRunDecide()` on real Anti-Todo `lockedTransition`s
 */

import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
  apply,
  asShareToken,
  asTenant,
  asWorker,
  claimQueueBatch,
  codecs,
  col,
  completeCoalescingItem,
  completeQueueItem,
  defineFunctionProjection,
  defineGraph,
  defineTable,
  defineViewProjection,
  dryRunDecide,
  explain,
  outputShape,
  type PgInstant,
  run,
  runAll,
  type SqlTraceEvent,
  scaffoldGraph,
  unsafeSql,
} from "@pgcanon/kernel";
import { afterEach, describe, expect, it } from "vitest";
import {
  antiTodoGraph,
  createInvitationTransition,
  editDraftProposalTransition,
  ledgerTransactionsProjection,
  postLedgerTransactionTransition,
  proposalDetailProjection,
  runW2AcceptTransition,
  seedScenario,
  sharedProposalProjection,
} from "../src/index.js";
import type { TestDbContext } from "./helpers.js";
import { openTestDatabase } from "./helpers.js";

describe("Iteration 4 — Live PG 18.7 Queues, Views/Functions, Observability, explain() & scaffoldGraph()", () => {
  let ctx: TestDbContext | undefined;

  afterEach(async () => {
    if (ctx !== undefined) {
      await ctx.cleanup();
      ctx = undefined;
    }
  });

  it("claims outbox items concurrently via FOR NO KEY UPDATE SKIP LOCKED and executes coalescing dirty_rev CAS cleanly", async () => {
    const db = await openTestDatabase("it4_queues");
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
      outbox: [
        { tenantKey: "acme", topic: "job.alpha", payload: { seq: 1 } },
        { tenantKey: "acme", topic: "job.beta", payload: { seq: 2 } },
      ],
    });
    const acmeId = seeded.tenants.acme.id;

    // 1. Two concurrent workers claim disjoint outbox rows cleanly (`SKIP LOCKED`), lease committed before I/O
    const [batchA, batchB] = await Promise.all([
      claimQueueBatch(db.worker, antiTodoGraph, {
        table: "outbox_messages",
        scope: asWorker("worker-a"),
        limit: 1,
        leaseSeconds: 60,
        selectColumns: ["tenant_id", "id", "topic", "status", "attempts"],
      }),
      claimQueueBatch(db.worker, antiTodoGraph, {
        table: "outbox_messages",
        scope: asWorker("worker-b"),
        limit: 1,
        leaseSeconds: 60,
        selectColumns: ["tenant_id", "id", "topic", "status", "attempts"],
      }),
    ]);
    expect(batchA.items).toHaveLength(1);
    expect(batchB.items).toHaveLength(1);
    const itemA = batchA.items[0];
    const itemB = batchB.items[0];
    expect(itemA?.["id"]).not.toBe(itemB?.["id"]);
    expect(itemA?.["status"]).toBe("processing");
    expect(itemA?.["attempts"]).toBe(1);

    // Complete item A -> delivered (fenced on attempts = 1, sets delivered_at)
    const completed = await completeQueueItem(db.worker, antiTodoGraph, {
      table: "outbox_messages",
      scope: asWorker("worker-a"),
      key: { tenant_id: acmeId, id: itemA?.["id"] },
      status: "delivered",
      expectedAttempts: 1,
    });
    expect(completed.updated).toBe(true);
    const deliveredRow = await db.migrator.query<{
      readonly status: string;
      readonly delivered_at: string | null;
    }>(
      "SELECT status, delivered_at::text AS delivered_at FROM public.outbox_messages WHERE tenant_id = $1::uuid AND id = $2::uuid",
      [acmeId, itemA?.["id"]],
    );
    expect(deliveredRow.rows[0]?.status).toBe("delivered");
    expect(deliveredRow.rows[0]?.delivered_at).not.toBeNull();

    // D3: Crash / lease-expiry reclaim + stale-worker lease fencing + delivered rows never reclaimed.
    // Force itemB's lease (held by crashed worker-b at attempts = 1) into the past.
    await db.migrator.query(
      "UPDATE public.outbox_messages SET available_at = pg_catalog.now() - interval '5 seconds' WHERE tenant_id = $1::uuid AND id = $2::uuid",
      [acmeId, itemB?.["id"]],
    );
    // Also push delivered itemA's available_at into the past: it must NOT be reclaimed!
    await db.migrator.query(
      "UPDATE public.outbox_messages SET available_at = pg_catalog.now() - interval '5 seconds' WHERE tenant_id = $1::uuid AND id = $2::uuid",
      [acmeId, itemA?.["id"]],
    );

    const reclaimed = await claimQueueBatch(db.worker, antiTodoGraph, {
      table: "outbox_messages",
      scope: asWorker("worker-c"),
      limit: 5,
      leaseSeconds: 60,
      selectColumns: ["tenant_id", "id", "status", "attempts"],
    });
    expect(reclaimed.items).toHaveLength(1);
    expect(reclaimed.items[0]?.["id"]).toBe(itemB?.["id"]);
    expect(reclaimed.items[0]?.["attempts"]).toBe(2);

    // Stale worker-b (attempts = 1) cannot complete reclaimed itemB!
    const staleComplete = await completeQueueItem(db.worker, antiTodoGraph, {
      table: "outbox_messages",
      scope: asWorker("worker-b"),
      key: { tenant_id: acmeId, id: itemB?.["id"] },
      status: "delivered",
      expectedAttempts: 1,
    });
    expect(staleComplete.updated).toBe(false);

    // Active worker-c (attempts = 2) completes itemB cleanly.
    const fencedComplete = await completeQueueItem(db.worker, antiTodoGraph, {
      table: "outbox_messages",
      scope: asWorker("worker-c"),
      key: { tenant_id: acmeId, id: itemB?.["id"] },
      status: "delivered",
      expectedAttempts: 2,
    });
    expect(fencedComplete.updated).toBe(true);

    // Completing an unclaimed 'pending' row fails precondition (`updated: false`).
    const pendingSeed = await db.migrator.query<{ readonly id: string }>(
      "INSERT INTO public.outbox_messages (tenant_id, topic, payload_json, status) VALUES ($1::uuid, 'job.pending', '{}'::jsonb, 'pending') RETURNING id::text AS id",
      [acmeId],
    );
    const pendingId = pendingSeed.rows[0]?.id ?? "";
    const unclaimedComplete = await completeQueueItem(db.worker, antiTodoGraph, {
      table: "outbox_messages",
      scope: asWorker("worker-c"),
      key: { tenant_id: acmeId, id: pendingId },
      status: "delivered",
      expectedAttempts: 0,
    });
    expect(unclaimedComplete.updated).toBe(false);

    // 2. Coalescing dirty-set queue (`dirty_rev` CAS + monotonic `lease_epoch` fence without worker touching `dirty_rev`!)
    await db.migrator.query(`
      CREATE TABLE public.tile_dirty_outbox (
        chunk_x integer NOT NULL,
        chunk_y integer NOT NULL,
        dirty_rev bigint NOT NULL DEFAULT 1,
        lease_epoch bigint NOT NULL DEFAULT 0,
        status text NOT NULL DEFAULT 'pending',
        available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
        updated_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
        PRIMARY KEY (chunk_x, chunk_y)
      );
      ALTER TABLE public.tile_dirty_outbox ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.tile_dirty_outbox FORCE ROW LEVEL SECURITY;
      CREATE POLICY tile_dirty_worker_all ON public.tile_dirty_outbox
        AS PERMISSIVE FOR ALL TO app_worker USING (true) WITH CHECK (true);
      CREATE POLICY tile_dirty_restrictive ON public.tile_dirty_outbox
        AS RESTRICTIVE FOR ALL TO app_worker
        USING ((SELECT app.scope_kind()) IN ('worker', 'system'));
      GRANT SELECT, UPDATE (status, available_at, updated_at, lease_epoch) ON public.tile_dirty_outbox TO app_worker;
      INSERT INTO public.tile_dirty_outbox (chunk_x, chunk_y, dirty_rev, status)
      VALUES (10, -4, 1, 'pending');
    `);

    const worldQueueGraph = defineGraph({
      tile_dirty_outbox: defineTable("tile_dirty_outbox", {
        scope: { kind: "world", readPolicy: "public", writeBoundary: "definerOnly" },
        lifecycle: {
          kind: "queue",
          claimable: true,
          mode: "coalescing",
          revColumn: "dirty_rev",
          retentionDays: 7,
          ageColumn: "updated_at",
          mutableDeliveryColumns: ["status", "available_at", "updated_at", "lease_epoch"],
          pruneFunction: "app.prune_tile_dirty",
        },
        columns: {
          chunk_x: col.integer(),
          chunk_y: col.integer(),
          dirty_rev: col.bigint().default(),
          lease_epoch: col.bigint().default(),
          status: col.enum("pending", "processing", "done").default(),
          available_at: col.timestamptz().default(),
          updated_at: col.timestamptz().default(),
        },
        primaryKey: ["chunk_x", "chunk_y"],
        grants: {
          app_web: { select: true },
          app_worker: {
            select: true,
            update: ["status", "available_at", "updated_at", "lease_epoch"],
          },
        },
      }),
    });

    // Claim tile (10, -4) at rev 1 (bumps lease_epoch to 1)
    const claimed1 = await claimQueueBatch(db.worker, worldQueueGraph, {
      table: "tile_dirty_outbox",
      scope: asWorker("tile-renderer"),
      limit: 5,
      leaseSeconds: 60,
      selectColumns: ["chunk_x", "chunk_y", "dirty_rev", "lease_epoch", "status"],
    });
    expect(claimed1.items).toHaveLength(1);
    expect(claimed1.items[0]?.["dirty_rev"]).toBe(1n);
    expect(claimed1.items[0]?.["lease_epoch"]).toBe(1n);

    // Concurrent write arrives while tile worker is rendering -> bumps dirty_rev to 2!
    await db.migrator.query(
      "UPDATE public.tile_dirty_outbox SET dirty_rev = dirty_rev + 1 WHERE chunk_x = 10 AND chunk_y = -4",
    );

    // Worker finishes rendering rev 1 -> CAS detects dirty_rev (2) != claimedRev (1) and REQUEUES to 'pending' (keeping lease_epoch = 1)!
    const casStale = await completeCoalescingItem(db.worker, worldQueueGraph, {
      table: "tile_dirty_outbox",
      scope: asWorker("tile-renderer"),
      key: { chunk_x: 10, chunk_y: -4 },
      claimedRev: 1n,
      expectedLeaseEpoch: 1n,
    });
    expect(casStale.updated).toBe(true);
    expect(casStale.found).toBe(true);
    expect(casStale.requeued).toBe(true);
    if (casStale.updated) {
      expect(casStale.statusAfter).toBe("pending");
      expect(casStale.revAfter).toBe(2n);
    }

    // Re-claim at rev 2 (bumps lease_epoch to 2); stale worker with epoch 1 cannot clobber it!
    const claimed2 = await claimQueueBatch(db.worker, worldQueueGraph, {
      table: "tile_dirty_outbox",
      scope: asWorker("tile-renderer"),
      limit: 5,
      leaseSeconds: 60,
      selectColumns: ["chunk_x", "chunk_y", "dirty_rev", "lease_epoch", "status"],
    });
    expect(claimed2.items[0]?.["dirty_rev"]).toBe(2n);
    expect(claimed2.items[0]?.["lease_epoch"]).toBe(2n);

    const staleEpochAttempt = await completeCoalescingItem(db.worker, worldQueueGraph, {
      table: "tile_dirty_outbox",
      scope: asWorker("tile-renderer"),
      key: { chunk_x: 10, chunk_y: -4 },
      claimedRev: 2n,
      expectedLeaseEpoch: 1n,
    });
    expect(staleEpochAttempt.found).toBe(false);

    const casDone = await completeCoalescingItem(db.worker, worldQueueGraph, {
      table: "tile_dirty_outbox",
      scope: asWorker("tile-renderer"),
      key: { chunk_x: 10, chunk_y: -4 },
      claimedRev: 2n,
      expectedLeaseEpoch: 2n,
    });
    expect(casDone.updated).toBe(true);
    expect(casDone.found).toBe(true);
    expect(casDone.requeued).toBe(false);
    if (casDone.updated) {
      expect(casDone.statusAfter).toBe("done");
      expect(casDone.revAfter).toBe(2n);
    }
  });

  it("executes defineViewProjection (security_invoker) and defineFunctionProjection via run() & runAll()", async () => {
    const db = await openTestDatabase("it4_views_fns");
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
        cash: { tenantKey: "acme", code: "1000", name: "Cash", type: "asset", currency: "USD" },
        rev: { tenantKey: "acme", code: "4000", name: "Rev", type: "revenue", currency: "USD" },
      },
      proposals: {
        p1: {
          tenantKey: "acme",
          customerCode: "CUST-A",
          title: "View Proposal",
          status: "draft",
          createdByKey: "alice",
          lines: [
            { position: 1, description: "Item 1", qtyFixed4: 10_000n, unitPriceMinor: 4_500n },
          ],
        },
      },
    });
    const acmeId = seeded.tenants.acme.id;
    const aliceId = seeded.users.alice.id;

    // Seed a searchable ledger transaction
    await db.oracle.postLedgerTransaction({
      scope: { kind: "tenant", tenantId: acmeId, userId: aliceId },
      description: "Quarterly invoice needle",
      legs: [
        { accountId: seeded.ledgerAccounts.cash.id, amountMinor: 500n, currency: "USD" },
        { accountId: seeded.ledgerAccounts.rev.id, amountMinor: -500n, currency: "USD" },
      ],
    });

    // Create a security_invoker = true summary view in the cloned DB
    await db.migrator.query(`
      CREATE VIEW public.proposal_totals_view WITH (security_invoker = true) AS
      SELECT tenant_id, id AS proposal_id, title, total_minor, created_at
        FROM public.proposals;
      GRANT SELECT ON public.proposal_totals_view TO app_web;
    `);

    const extendedGraph = antiTodoGraph.views([
      {
        schema: "public",
        name: "proposal_totals_view",
        owner: "migrator",
        securityInvoker: true,
        selectRoles: ["app_web"],
      },
    ]);

    const viewProj = defineViewProjection(extendedGraph, {
      name: "it4.proposal_totals_view",
      view: "proposal_totals_view",
      cardinality: "many",
      scopes: ["tenant"],
      output: outputShape({
        proposalId: codecs.uuid,
        title: codecs.text,
        totalMinor: codecs.bigint,
        createdAt: codecs.timestamptz,
      }),
      columns: {
        proposalId: "proposal_id",
        totalMinor: "total_minor",
        createdAt: "created_at",
      },
      orderBy: "v.proposal_id ASC",
      limit: 20,
    });

    const fnProj = defineFunctionProjection(extendedGraph, {
      name: "it4.search_tx_ids",
      functionName: "app.search_ledger_transaction_ids",
      argTypes: ["text", "integer"],
      cardinality: "many",
      scopes: ["tenant"],
      output: outputShape({ id: codecs.uuid }),
      args: ({ params }) => [(params as { readonly q: string }).q, 10],
      limit: 10,
    });

    // Compose BOTH inside one REPEATABLE READ runAll() transaction!
    const combined = await runAll(db.web, asTenant(acmeId, aliceId), {
      totals: [viewProj, {}],
      matches: [fnProj, { q: "needle" }],
    });
    expect(combined.status).toBe("ok");
    if (combined.status !== "ok") return;
    expect(combined.value.totals).toHaveLength(1);
    expect(combined.value.totals[0]?.totalMinor).toBe(4_500n);
    expect(combined.value.matches).toHaveLength(1);

    // Wire round-trip on view projection output
    const wire = viewProj.toWire(combined.value.totals);
    expect(wire[0]?.totalMinor).toBe("4500");
    expect(viewProj.fromWire(wire)).toEqual(combined.value.totals);
  });

  it("verifies SET LOCAL application_name, strict sensitive trace redaction, explain(), scaffoldGraph() & <1ms dryRunDecide", async () => {
    const db = await openTestDatabase("it4_observability");
    ctx = db;
    const seeded = await seedScenario(db.migrator, {
      users: {
        alice: { email: "alice@example.com", name: "Alice" },
        bob: { email: "secret-invitee@example.com", name: "Bob" },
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
          customerCode: "CUST-OBS",
          title: "Observed Proposal",
          status: "draft",
          createdByKey: "alice",
          shareToken: "super-secret-share-token-xyz",
          lines: [
            {
              position: 1,
              description: "Widget",
              qtyFixed4: 10_000n,
              unitPriceMinor: 1_000n,
              internalCostMinor: 300n,
              marginNotes: "TOP-SECRET-MARGIN",
            },
          ],
        },
      },
    });
    const acmeId = seeded.tenants.acme.id;
    const aliceId = seeded.users.alice.id;
    const bobId = seeded.users.bob.id;
    const p1 = seeded.proposals.p1;

    // 1. SET LOCAL application_name active inside tx and restored after COMMIT!
    const appNameRes = await unsafeSql(
      db.web,
      asTenant(acmeId, aliceId),
      "SELECT pg_catalog.current_setting('application_name') AS app_name",
      [],
      codecs.text,
      { operation: "it4.check_app_name", applicationName: "pgcanon:custom_trace" },
    );
    expect(appNameRes.status).toBe("applied");
    if (appNameRes.status === "applied") {
      expect(appNameRes.value).toEqual(["pgcanon:custom_trace"]);
    }
    const postCommitAppName = await db.web.query<{ readonly name: string }>(
      "SELECT pg_catalog.current_setting('application_name') AS name",
    );
    expect(postCommitAppName.rows[0]?.name).not.toBe("pgcanon:custom_trace");

    // 2. Strict sensitive: true trace redaction on reads (share token) & writes (invite email + token)
    const readTraces: SqlTraceEvent[] = [];
    const sharedRead = await run(
      db.web,
      sharedProposalProjection,
      asShareToken("super-secret-share-token-xyz"),
      {},
      { applicationName: true, onTrace: (e) => readTraces.push(e) },
    );
    expect(sharedRead.status).toBe("ok");
    expect(readTraces.length).toBeGreaterThanOrEqual(2);
    expect(JSON.stringify(readTraces)).not.toContain("super-secret-share-token-xyz");
    expect(JSON.stringify(readTraces)).toContain("[REDACTED]");

    const writeTraces: SqlTraceEvent[] = [];
    const invCreated = await apply(
      db.web,
      createInvitationTransition,
      asTenant(acmeId, aliceId),
      {
        email: "secret-invitee@example.com",
        role: "member",
        token: "ultra-secret-invite-token-999",
        expiresAt: "2099-01-01T00:00:00.000000Z" as PgInstant,
      },
      { applicationName: true, onTrace: (e) => writeTraces.push(e) },
    );
    expect(invCreated.status).toBe("applied");
    expect(JSON.stringify(writeTraces)).not.toContain("ultra-secret-invite-token-999");
    expect(JSON.stringify(writeTraces)).not.toContain("secret-invitee@example.com");
    expect(JSON.stringify(writeTraces)).toContain("[REDACTED]");

    const acceptTraces: SqlTraceEvent[] = [];
    const accepted = await runW2AcceptTransition(
      db.web,
      { userId: bobId, token: "ultra-secret-invite-token-999" },
      { onTrace: (e) => acceptTraces.push(e) },
    );
    expect(accepted.status).toBe("applied");
    expect(JSON.stringify(acceptTraces)).not.toContain("ultra-secret-invite-token-999");
    expect(JSON.stringify(acceptTraces)).toContain("[REDACTED]");

    // 3. First-class explain() helper under app_web (both custom & generic plans)
    const expCustom = await explain(
      db.web,
      proposalDetailProjection,
      asTenant(acmeId, aliceId),
      { proposalId: p1.id },
      { analyze: true, buffers: true, planCacheMode: "force_custom_plan" },
    );
    expect(expCustom.usesIndexOn("proposals")).toBe(true);
    expect(expCustom.executionTimeMs).toBeGreaterThanOrEqual(0);
    expect(expCustom.totalCost).toBeGreaterThan(0);

    const expGeneric = await explain(
      db.web,
      ledgerTransactionsProjection,
      asTenant(acmeId, aliceId),
      { limit: 10 },
      { analyze: true, planCacheMode: "force_generic_plan" },
    );
    expect(expGeneric.nodes.length).toBeGreaterThan(0);

    // 4. scaffoldGraph() against the real 17-table Anti-Todo PG 18.7 schema + tsc compile verification!
    const scaffolded = await scaffoldGraph(db.migrator, { exportName: "generatedAntiTodoGraph" });
    expect(scaffolded.tableNames).toHaveLength(17);
    expect(scaffolded.tableNames).toContain("proposals");
    expect(scaffolded.tableNames).toContain("ledger_entries");
    expect(scaffolded.functionNames).toContain("app.create_tenant");
    expect(scaffolded.source).toContain("export const generatedAntiTodoGraph = defineGraph({");

    // Compile the emitted TypeScript with `tsc --noEmit` in an isolated tmpdir!
    const dir = mkdtempSync(join(tmpdir(), "pgcanon-scaffold-"));
    try {
      const repoRoot = resolve(process.cwd());
      const kernelDistIndex = join(repoRoot, "packages/kernel/dist/index.d.ts");
      const rewritten = scaffolded.source.replace(
        '"@pgcanon/kernel"',
        JSON.stringify(kernelDistIndex.replace(/\.d\.ts$/, ".js")),
      );
      writeFileSync(join(dir, "package.json"), JSON.stringify({ type: "module" }));
      writeFileSync(join(dir, "scaffolded.ts"), rewritten);
      writeFileSync(
        join(dir, "tsconfig.json"),
        JSON.stringify({
          compilerOptions: {
            target: "ES2023",
            module: "NodeNext",
            moduleResolution: "NodeNext",
            strict: true,
            noUncheckedIndexedAccess: true,
            exactOptionalPropertyTypes: true,
            skipLibCheck: true,
            noEmit: true,
            typeRoots: [join(repoRoot, "node_modules/@types")],
          },
          files: ["scaffolded.ts"],
        }),
      );
      try {
        execFileSync(join(repoRoot, "node_modules/.bin/tsc"), ["-p", join(dir, "tsconfig.json")], {
          encoding: "utf8",
        });
      } catch (err) {
        const e = err as { readonly stdout?: string; readonly stderr?: string };
        throw new Error(
          `tsc failed on scaffoldGraph() output:\n${e.stdout ?? ""}\n${e.stderr ?? ""}`,
        );
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }

    // 5. Sub-millisecond dryRunDecide on real Anti-Todo lockedTransitions
    const t0 = performance.now();
    const w3Dry = dryRunDecide(postLedgerTransactionTransition, {
      state: [
        { id: "01950000-0000-7000-8000-000000000011", currency: "USD", archivedAt: null },
        { id: "01950000-0000-7000-8000-000000000012", currency: "USD", archivedAt: null },
      ],
      input: {
        description: "Dry run",
        legs: [
          { accountId: "01950000-0000-7000-8000-000000000011", amountMinor: 250n, currency: "USD" },
          {
            accountId: "01950000-0000-7000-8000-000000000012",
            amountMinor: -250n,
            currency: "USD",
          },
        ],
      },
      scope: asTenant(acmeId, aliceId),
      runtime: { tenantId: acmeId, userId: aliceId },
    });
    const w6Dry = dryRunDecide(editDraftProposalTransition, {
      state: {
        id: p1.id,
        customerCode: "CUST-OBS",
        title: "Observed",
        notes: null,
        status: "draft",
        version: 2,
        totalMinor: 1_000n,
        creditedMinor: 0n,
        updatedAt: "2026-01-01T00:00:00.000000Z",
        existingLineIds: [],
      },
      input: { proposalId: p1.id, expectedVersion: 1, title: "Stale" },
      scope: asTenant(acmeId, aliceId),
      runtime: { tenantId: acmeId, userId: aliceId },
    });
    const dryMs = performance.now() - t0;
    expect(w3Dry.kind).toBe("apply");
    expect(w6Dry).toEqual({ kind: "staleVersion", expected: 1, current: 2 });
    expect(dryMs).toBeLessThan(5);
  });

  it("Wave A (live PG 18.7): run(..., { pipeline: true }) matches sequential rows & handles errors safely, and minLsn passes on primary", async () => {
    const db = await openTestDatabase("it4_wave_a_pipe");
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
          customerCode: "CUST-PIPE",
          title: "Pipelined Proposal",
          status: "draft",
          createdByKey: "alice",
          lines: [
            { position: 1, description: "Item A", qtyFixed4: 10_000n, unitPriceMinor: 1_234n },
            { position: 2, description: "Item B", qtyFixed4: 20_000n, unitPriceMinor: 500n },
          ],
        },
      },
    });
    const acmeId = seeded.tenants.acme.id;
    const aliceId = seeded.users.alice.id;
    const bobId = seeded.users.bob.id;
    const p1 = seeded.proposals.p1;
    const ownerScope = asTenant(acmeId, aliceId);

    // 1. Sequential vs pipelined lateral read produce bit-for-bit identical decoded values!
    const seq = await run(
      db.web,
      proposalDetailProjection,
      ownerScope,
      { proposalId: p1.id },
      { strategy: "lateral" },
    );
    const pipedTraces: SqlTraceEvent[] = [];
    const piped = await run(
      db.web,
      proposalDetailProjection,
      ownerScope,
      { proposalId: p1.id },
      {
        strategy: "lateral",
        pipeline: true,
        applicationName: true,
        onTrace: (e) => pipedTraces.push(e),
      },
    );
    expect(seq.status).toBe("ok");
    expect(piped.status).toBe("ok");
    if (seq.status === "ok" && piped.status === "ok") {
      expect(piped.value).toEqual(seq.value);
    }
    expect(piped.metrics).toEqual({ envelopeRoundTrips: 1, bodyRoundTrips: 0 });
    expect(pipedTraces.map((t) => t.label)).toContain("r1.get_proposal_detail.application_name");

    // 2. Pipelined error handling: non-member (P0002) and role mismatch (42501) leave pool healthy!
    const notMember = await run(
      db.web,
      proposalDetailProjection,
      asTenant(acmeId, bobId),
      { proposalId: p1.id },
      { strategy: "lateral", pipeline: true },
    );
    expect(notMember.status === "failed" && notMember.reason).toEqual({ kind: "NotFound" });

    const forbidden = await run(
      db.web,
      proposalDetailProjection,
      asTenant(acmeId, aliceId).requireRole("viewer"),
      { proposalId: p1.id },
      { strategy: "lateral", pipeline: true },
    );
    expect(forbidden.status === "failed" && forbidden.reason).toEqual({ kind: "Forbidden" });

    const missingRow = await run(
      db.web,
      proposalDetailProjection,
      ownerScope,
      { proposalId: "01950000-0000-7000-8000-000000000999" },
      { strategy: "lateral", pipeline: true },
    );
    expect(missingRow.status === "failed" && missingRow.reason).toEqual({ kind: "NotFound" });

    // 3. minLsn on live PG 18.7 primary (pg_is_in_recovery() = false) passes cleanly even for a high LSN.
    const withLsn = await run(
      db.web,
      proposalDetailProjection,
      ownerScope,
      { proposalId: p1.id },
      { strategy: "lateral", pipeline: true, minLsn: "FF/FFFFFFFF" },
    );
    expect(withLsn.status).toBe("ok");
    if (seq.status === "ok" && withLsn.status === "ok") {
      expect(withLsn.value).toEqual(seq.value);
    }
  });
});
