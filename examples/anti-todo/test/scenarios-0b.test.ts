/**
 * Core invariant: Exercises all seven Iteration 0b scenarios (`R1`, `R2`, `R4`,
 * `W3`, `W4`, `W5`, `W6`) on real cloned PG 18 databases — proving canonical
 * lossless codecs (`bigint > 2^53 - 1`, `YYYY-MM-DDTHH:MM:SS.ffffffZ`), same-ms
 * microsecond keyset pagination, `visibleTo` masking, `search_owner` FTS,
 * advisory-locked receipts (`NULLS NOT DISTINCT`), DB ledger/proposal/batch
 * triggers, OCC `StaleVersion`, and PG 18 scoped `MERGE` vs `three-step`.
 */

import { isPgDatabaseError } from "@pgcanon/kernel";
import { afterEach, describe, expect, it } from "vitest";
import { proposalDetailToWire, seedScenario } from "../src/index.js";
import type { TestDbContext } from "./helpers.js";
import { openTestDatabase } from "./helpers.js";

const BIG_SAFE_PLUS_TWO = 9007199254740993n; // 2^53 + 1 (loses precision if coerced to JS Number!)
const CANONICAL_INSTANT_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/;

describe("Iteration 0b — Scenarios R1, R2, R4, W3, W4, W5, W6", () => {
  let ctx: TestDbContext | undefined;

  afterEach(async () => {
    if (ctx !== undefined) {
      await ctx.cleanup();
      ctx = undefined;
    }
  });

  it("R1 & R2: decodes bigint > 2^53 - 1 and canonical PgInstant identically across lateral & batched, enforces visibleTo & share token", async () => {
    ctx = await openTestDatabase("r1_r2_proposals");
    const seeded = await seedScenario(ctx.migrator, {
      users: {
        alice: { email: "alice@example.com", name: "Alice" },
        viewer: { email: "viewer@example.com", name: "Viewer" },
        bob: { email: "bob@example.com", name: "Bob" },
      },
      tenants: {
        acme: {
          name: "Acme",
          createdByKey: "alice",
          members: [
            { userKey: "alice", role: "owner" },
            { userKey: "viewer", role: "viewer" },
          ],
        },
        beta: {
          name: "Beta",
          createdByKey: "bob",
          members: [{ userKey: "bob", role: "owner" }],
        },
      },
      proposals: {
        bigProp: {
          tenantKey: "acme",
          customerCode: "MEGA-CORP",
          title: "Enterprise Platform",
          notes: "Confidential deal",
          status: "sent",
          shareToken: "share-tok-acme-enterprise",
          createdByKey: "alice",
          lines: [
            {
              position: 1,
              description: "Core License",
              qtyFixed4: 10_000n,
              unitPriceMinor: BIG_SAFE_PLUS_TWO,
              internalCostMinor: 4000000000000001n,
              marginNotes: "55% margin target",
            },
            {
              position: 2,
              description: "Onboarding",
              qtyFixed4: 25_000n,
              unitPriceMinor: 1001n, // 2.5 * 1001 = 2502.5 -> half-even -> 2502
              internalCostMinor: 500n,
              marginNotes: "Flat cost",
            },
          ],
        },
        otherProp: {
          tenantKey: "beta",
          customerCode: "OTHER",
          title: "Beta Deal",
          createdByKey: "bob",
          lines: [
            {
              position: 1,
              description: "Secret Beta Line",
              qtyFixed4: 10_000n,
              unitPriceMinor: 100n,
            },
          ],
        },
      },
      creditAdjustments: {
        c1: {
          tenantKey: "acme",
          proposalKey: "bigProp",
          amountMinor: 1_000n,
          reason: "Initial goodwill",
          createdByKey: "alice",
        },
        c2: {
          tenantKey: "acme",
          proposalKey: "bigProp",
          amountMinor: 2_500n,
          reason: "Revised goodwill",
          supersedesKey: "c1",
          createdByKey: "alice",
        },
      },
    });

    // Seal batch so R1 exercises credit_adjustments -> export_batch_items -> export_batches join!
    const sealed = await ctx.oracle.sealExportBatch({
      tenantId: seeded.tenants.acme.id,
      userId: seeded.users.alice.id,
      batchCode: "EXP-2026-01",
    });
    expect(sealed.status).toBe("applied");

    // R1 lateral vs batched parity as owner
    const lateral = await ctx.oracle.getProposalDetail({
      tenantId: seeded.tenants.acme.id,
      userId: seeded.users.alice.id,
      proposalId: seeded.proposals.bigProp.id,
      strategy: "lateral",
    });
    const batched = await ctx.oracle.getProposalDetail({
      tenantId: seeded.tenants.acme.id,
      userId: seeded.users.alice.id,
      proposalId: seeded.proposals.bigProp.id,
      strategy: "batched",
    });

    expect(lateral.status).toBe("ok");
    expect(batched.status).toBe("ok");
    if (lateral.status !== "ok" || batched.status !== "ok") return;

    expect(lateral.metrics.bodyRoundTrips).toBe(1);
    expect(batched.metrics.bodyRoundTrips).toBe(3);
    expect(lateral.value).toEqual(batched.value);

    // Lossless bigint > 2^53 - 1 top-level and nested + half-even rounding!
    expect(lateral.value.totalMinor).toBe(BIG_SAFE_PLUS_TWO + 2502n);
    expect(lateral.value.lines[0]?.unitPriceMinor).toBe(BIG_SAFE_PLUS_TWO);
    expect(lateral.value.lines[0]?.internalCostMinor).toBe(4000000000000001n);
    expect(lateral.value.lines[0]?.marginNotes).toBe("55% margin target");
    expect(lateral.value.lines[1]?.lineTotalMinor).toBe(2502n);
    // Credited minor honors supersedes_id (2500 active, NOT 1000 + 2500 = 3500!).
    expect(lateral.value.creditedMinor).toBe(2_500n);
    expect(lateral.value.activeCreditsSumMinor).toBe(2_500n);
    expect(lateral.value.creditAdjustments).toHaveLength(2);
    expect(lateral.value.creditAdjustments[0]?.exportBatch?.batchCode).toBe("EXP-2026-01");
    expect(lateral.value.createdAt).toMatch(CANONICAL_INSTANT_RE);
    expect(lateral.value.lines[0]?.createdAt).toMatch(CANONICAL_INSTANT_RE);

    // .toWire() serializes cleanly with JSON.stringify without BigInt errors.
    const wireJson = JSON.stringify(proposalDetailToWire(lateral.value));
    expect(wireJson).toContain('"9007199254740993"');

    // SQL role masking: viewer sees null for internalCostMinor & marginNotes!
    const viewerView = await ctx.oracle.getProposalDetail({
      tenantId: seeded.tenants.acme.id,
      userId: seeded.users.viewer.id,
      proposalId: seeded.proposals.bigProp.id,
      strategy: "lateral",
    });
    expect(viewerView.status).toBe("ok");
    if (viewerView.status === "ok") {
      expect(viewerView.value.lines[0]?.internalCostMinor).toBeNull();
      expect(viewerView.value.lines[0]?.marginNotes).toBeNull();
    }

    // R2: verified share token view exposes zero internal fields and isolates strictly to 1 proposal.
    const shared = await ctx.oracle.getSharedProposal({ token: "share-tok-acme-enterprise" });
    expect(shared.status).toBe("ok");
    if (shared.status === "ok") {
      expect(shared.value.title).toBe("Enterprise Platform");
      expect(shared.value.totalMinor).toBe(BIG_SAFE_PLUS_TWO + 2502n);
      expect(shared.value.lines).toHaveLength(2);
      expect("internalCostMinor" in (shared.value.lines[0] ?? {})).toBe(false);
      expect("marginNotes" in (shared.value.lines[0] ?? {})).toBe(false);
    }

    const badShare = await ctx.oracle.getSharedProposal({ token: "bogus-share-token" });
    expect(badShare.status).toBe("failed");
    if (badShare.status === "failed") {
      expect(badShare.reason).toEqual({ kind: "NotFound" });
    }
  });

  it("R4: hides archived accounts by default while preserving historical entries, searches via search_owner, and paginates same-ms microseconds losslessly", async () => {
    ctx = await openTestDatabase("r4_ledger_explorer");
    const seeded = await seedScenario(ctx.migrator, {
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
        beta: {
          name: "Beta",
          createdByKey: "bob",
          members: [{ userKey: "bob", role: "owner" }],
        },
      },
      ledgerAccounts: {
        cash: { tenantKey: "acme", code: "1000", name: "Cash", type: "asset", currency: "USD" },
        legacyRev: {
          tenantKey: "acme",
          code: "4000",
          name: "Legacy Revenue",
          type: "revenue",
          currency: "USD",
        },
        betaCash: {
          tenantKey: "beta",
          code: "1000",
          name: "Beta Cash",
          type: "asset",
          currency: "USD",
        },
        betaRev: {
          tenantKey: "beta",
          code: "4000",
          name: "Beta Rev",
          type: "revenue",
          currency: "USD",
        },
      },
    });

    const acmeId = seeded.tenants.acme.id;
    const aliceId = seeded.users.alice.id;

    // Seed 4 Acme transactions sharing the EXACT SAME MILLISECOND (differing only by microseconds!)
    // plus 1 Beta transaction containing the same search word to prove zero cross-tenant search leak.
    const microStamps = [
      "2026-06-15T12:00:00.123451Z",
      "2026-06-15T12:00:00.123452Z",
      "2026-06-15T12:00:00.123453Z",
      "2026-06-15T12:00:00.123454Z",
    ] as const;

    const conn = await ctx.migrator.connect();
    try {
      await conn.query("BEGIN");
      for (let i = 0; i < microStamps.length; i += 1) {
        const desc = i === 2 ? "Quarterly unicorn settlement #3" : `Standard settlement #${i + 1}`;
        const tx = await conn.query<{ readonly id: string }>(
          `INSERT INTO public.ledger_transactions (
             tenant_id, description, entry_count, recorded_by_user_id, created_at
           )
           VALUES ($1::uuid, $2::text, 2, $3::uuid, $4::timestamptz)
           RETURNING id::text AS id`,
          [acmeId, desc, aliceId, microStamps[i]],
        );
        const txId = tx.rows[0]?.id;
        await conn.query(
          `INSERT INTO public.ledger_entries (tenant_id, transaction_id, account_id, amount_minor, currency, created_at)
           VALUES
             ($1::uuid, $2::uuid, $3::uuid, $5::bigint, 'USD', $6::timestamptz),
             ($1::uuid, $2::uuid, $4::uuid, (-$5::bigint), 'USD', $6::timestamptz)`,
          [
            acmeId,
            txId,
            seeded.ledgerAccounts.cash.id,
            seeded.ledgerAccounts.legacyRev.id,
            String(1000 + i),
            microStamps[i],
          ],
        );
      }

      // Beta tx with same keyword "unicorn" -> MUST NOT leak into Acme's search_owner results!
      const betaTx = await conn.query<{ readonly id: string }>(
        `INSERT INTO public.ledger_transactions (
           tenant_id, description, entry_count, recorded_by_user_id
         )
         VALUES ($1::uuid, 'Beta unicorn secret', 2, $2::uuid)
         RETURNING id::text AS id`,
        [seeded.tenants.beta.id, seeded.users.bob.id],
      );
      await conn.query(
        `INSERT INTO public.ledger_entries (tenant_id, transaction_id, account_id, amount_minor, currency)
         VALUES
           ($1::uuid, $2::uuid, $3::uuid, 500, 'USD'),
           ($1::uuid, $2::uuid, $4::uuid, -500, 'USD')`,
        [
          seeded.tenants.beta.id,
          betaTx.rows[0]?.id,
          seeded.ledgerAccounts.betaCash.id,
          seeded.ledgerAccounts.betaRev.id,
        ],
      );

      // Archive legacyRev AFTER historical entries were posted!
      await conn.query(
        "UPDATE public.ledger_accounts SET archived_at = pg_catalog.now() WHERE tenant_id = $1::uuid AND id = $2::uuid",
        [acmeId, seeded.ledgerAccounts.legacyRev.id],
      );
      await conn.query("COMMIT");
    } finally {
      conn.release();
    }

    // Page 1 (limit 2): gets .123454Z and .123453Z; hides archived account on `accounts`,
    // while keeping archived account on `transactions[].entries[]`!
    const page1 = await ctx.oracle.exploreLedger({
      tenantId: acmeId,
      userId: aliceId,
      limit: 2,
    });
    expect(page1.status).toBe("ok");
    if (page1.status !== "ok") return;

    expect(page1.value.accounts.map((a) => a.code)).toEqual(["1000"]);
    expect(page1.value.transactions.map((t) => t.createdAt)).toEqual([
      "2026-06-15T12:00:00.123454Z",
      "2026-06-15T12:00:00.123453Z",
    ]);
    expect(
      page1.value.transactions[0]?.entries.some(
        (e) => e.accountCode === "4000" && e.accountArchivedAt !== null,
      ),
    ).toBe(true);
    expect(page1.value.nextCursor).not.toBeNull();

    // Page 2 using microsecond keyset cursor -> gets .123452Z and .123451Z with zero drops/dups!
    const page2 = await ctx.oracle.exploreLedger({
      tenantId: acmeId,
      userId: aliceId,
      limit: 2,
      includeArchivedAccounts: true,
      ...(page1.value.nextCursor !== null ? { cursor: page1.value.nextCursor } : {}),
    });
    expect(page2.status).toBe("ok");
    if (page2.status !== "ok") return;

    expect(page2.value.accounts.map((a) => a.code)).toEqual(["1000", "4000"]);
    expect(page2.value.transactions.map((t) => t.createdAt)).toEqual([
      "2026-06-15T12:00:00.123452Z",
      "2026-06-15T12:00:00.123451Z",
    ]);
    expect(page2.value.nextCursor).toBeNull();

    // Search via search_owner finds Acme's "unicorn" tx and ZERO Beta rows!
    const searchRes = await ctx.oracle.exploreLedger({
      tenantId: acmeId,
      userId: aliceId,
      searchQuery: "unicorn",
      limit: 10,
    });
    expect(searchRes.status).toBe("ok");
    if (searchRes.status === "ok") {
      expect(searchRes.value.transactions).toHaveLength(1);
      expect(searchRes.value.transactions[0]?.description).toBe("Quarterly unicorn settlement #3");
    }
  });

  it("W3: posts double-entry transactions (web & worker), replays/conflicts receipts (NULLS NOT DISTINCT), and enforces DB ledger triggers", async () => {
    ctx = await openTestDatabase("w3_ledger");
    const seeded = await seedScenario(ctx.migrator, {
      users: {
        alice: { email: "alice@example.com", name: "Alice" },
        carol: { email: "carol@example.com", name: "Carol" },
      },
      tenants: {
        acme: {
          name: "Acme",
          createdByKey: "alice",
          members: [
            { userKey: "alice", role: "owner" },
            { userKey: "carol", role: "member" },
          ],
        },
      },
      ledgerAccounts: {
        cashUsd: {
          tenantKey: "acme",
          code: "1000",
          name: "Cash USD",
          type: "asset",
          currency: "USD",
        },
        revUsd: {
          tenantKey: "acme",
          code: "4000",
          name: "Rev USD",
          type: "revenue",
          currency: "USD",
        },
        cashEur: {
          tenantKey: "acme",
          code: "1010",
          name: "Cash EUR",
          type: "asset",
          currency: "EUR",
        },
        archivedAcc: {
          tenantKey: "acme",
          code: "9999",
          name: "Closed",
          type: "expense",
          currency: "USD",
          archived: true,
        },
      },
    });
    const acmeId = seeded.tenants.acme.id;
    const aliceId = seeded.users.alice.id;
    const carolId = seeded.users.carol.id;

    // 1. Rejected unbalanced attempt does NOT burn the idempotency key!
    const badAttempt = await ctx.oracle.postLedgerTransaction({
      scope: { kind: "tenant", tenantId: acmeId, userId: aliceId },
      description: "Invoice #1",
      idempotencyKey: "inv-1",
      legs: [
        { accountId: seeded.ledgerAccounts.cashUsd.id, amountMinor: 1000n, currency: "USD" },
        { accountId: seeded.ledgerAccounts.revUsd.id, amountMinor: -900n, currency: "USD" },
      ],
    });
    expect(badAttempt.status).toBe("rejected");
    if (badAttempt.status === "rejected") {
      expect(badAttempt.reason).toMatchObject({ kind: "GuardFailed", guard: "unbalanced" });
    }

    // 2. Corrected request with the SAME key succeeds (carrying bigint > 2^53 - 1!).
    const applied = await ctx.oracle.postLedgerTransaction({
      scope: { kind: "tenant", tenantId: acmeId, userId: aliceId },
      description: "Invoice #1",
      externalRef: "EXT-001",
      idempotencyKey: "inv-1",
      legs: [
        {
          accountId: seeded.ledgerAccounts.cashUsd.id,
          amountMinor: BIG_SAFE_PLUS_TWO,
          currency: "USD",
        },
        {
          accountId: seeded.ledgerAccounts.revUsd.id,
          amountMinor: -BIG_SAFE_PLUS_TWO,
          currency: "USD",
        },
      ],
    });
    expect(applied.status).toBe("applied");
    if (applied.status !== "applied") return;
    expect(applied.value.totalDebitMinor).toBe(BIG_SAFE_PLUS_TWO);
    expect(applied.receiptId).toBeDefined();

    // 3. Replay restores exact bigint & PgInstant codecs!
    const replayed = await ctx.oracle.postLedgerTransaction({
      scope: { kind: "tenant", tenantId: acmeId, userId: aliceId },
      description: "Invoice #1",
      externalRef: "EXT-001",
      idempotencyKey: "inv-1",
      legs: [
        {
          accountId: seeded.ledgerAccounts.cashUsd.id,
          amountMinor: BIG_SAFE_PLUS_TWO,
          currency: "USD",
        },
        {
          accountId: seeded.ledgerAccounts.revUsd.id,
          amountMinor: -BIG_SAFE_PLUS_TWO,
          currency: "USD",
        },
      ],
    });
    expect(replayed.status).toBe("replayed");
    if (replayed.status === "replayed") {
      expect(replayed.value).toEqual(applied.value);
      expect(replayed.receiptId).toBe(applied.receiptId);
    }

    // 4. Same key with mutated amount -> IdempotencyConflict!
    const conflict = await ctx.oracle.postLedgerTransaction({
      scope: { kind: "tenant", tenantId: acmeId, userId: aliceId },
      description: "Invoice #1",
      externalRef: "EXT-001",
      idempotencyKey: "inv-1",
      legs: [
        { accountId: seeded.ledgerAccounts.cashUsd.id, amountMinor: 500n, currency: "USD" },
        { accountId: seeded.ledgerAccounts.revUsd.id, amountMinor: -500n, currency: "USD" },
      ],
    });
    expect(conflict.status).toBe("rejected");
    if (conflict.status === "rejected") {
      expect(conflict.reason).toEqual({ kind: "IdempotencyConflict", key: "inv-1" });
    }

    // 5. Shared idempotencyScope (principal_key IS NULL + UNIQUE NULLS NOT DISTINCT) replays across Alice & Carol!
    const shared1 = await ctx.oracle.postLedgerTransaction({
      scope: { kind: "tenant", tenantId: acmeId, userId: aliceId },
      description: "Shared key tx",
      idempotencyKey: "shared-key-1",
      idempotencyScope: "shared",
      legs: [
        { accountId: seeded.ledgerAccounts.cashUsd.id, amountMinor: 250n, currency: "USD" },
        { accountId: seeded.ledgerAccounts.revUsd.id, amountMinor: -250n, currency: "USD" },
      ],
    });
    expect(shared1.status).toBe("applied");

    const sharedReplayByCarol = await ctx.oracle.postLedgerTransaction({
      scope: { kind: "tenant", tenantId: acmeId, userId: carolId },
      description: "Shared key tx",
      idempotencyKey: "shared-key-1",
      idempotencyScope: "shared",
      legs: [
        { accountId: seeded.ledgerAccounts.cashUsd.id, amountMinor: 250n, currency: "USD" },
        { accountId: seeded.ledgerAccounts.revUsd.id, amountMinor: -250n, currency: "USD" },
      ],
    });
    expect(sharedReplayByCarol.status).toBe("replayed");

    // 6. Worker asSystem post + verified DuplicateExternalRef mapping!
    const workerPost = await ctx.oracle.postLedgerTransaction({
      scope: { kind: "system", tenantId: acmeId, actor: "worker:billing", reason: "auto-post" },
      description: "Worker settlement",
      externalRef: "WORKER-1",
      idempotencyKey: "worker-key-1",
      legs: [
        { accountId: seeded.ledgerAccounts.cashUsd.id, amountMinor: 700n, currency: "USD" },
        { accountId: seeded.ledgerAccounts.revUsd.id, amountMinor: -700n, currency: "USD" },
      ],
    });
    expect(workerPost.status).toBe("applied");

    const dupRef = await ctx.oracle.postLedgerTransaction({
      scope: { kind: "tenant", tenantId: acmeId, userId: aliceId },
      description: "Duplicate ext ref",
      externalRef: "EXT-001",
      legs: [
        { accountId: seeded.ledgerAccounts.cashUsd.id, amountMinor: 100n, currency: "USD" },
        { accountId: seeded.ledgerAccounts.revUsd.id, amountMinor: -100n, currency: "USD" },
      ],
    });
    expect(dupRef.status).toBe("rejected");
    if (dupRef.status === "rejected") {
      expect(dupRef.reason).toEqual({
        kind: "ConstraintViolation",
        code: "DuplicateExternalRef",
        constraint: "ledger_transactions_tenant_external_ref_unique",
      });
    }

    // 7. DB-authoritative raw SQL probes (zero-leg header, post-hoc append, currency FK, archived account)!
    // 7a. Zero-leg header fails at COMMIT via deferred ledger_transactions_entry_count_seal!
    const rawConn = await ctx.migrator.connect();
    try {
      await rawConn.query("BEGIN");
      await rawConn.query(
        `INSERT INTO public.ledger_transactions (tenant_id, description, entry_count, recorded_by_user_id)
         VALUES ($1::uuid, 'Zero legs', 2, $2::uuid)`,
        [acmeId, aliceId],
      );
      await expect(rawConn.query("COMMIT")).rejects.toSatisfy(
        (err: unknown) =>
          isPgDatabaseError(err) &&
          err.code === "23514" &&
          err.constraint === "ledger_transactions_entry_count_seal",
      );
      await rawConn.query("ROLLBACK").catch(() => {});

      // 7b. Post-hoc append of 2 more balancing legs to committed tx fails immediately!
      await expect(
        rawConn.query(
          `INSERT INTO public.ledger_entries (tenant_id, transaction_id, account_id, amount_minor, currency)
           VALUES
             ($1::uuid, $2::uuid, $3::uuid, 10, 'USD'),
             ($1::uuid, $2::uuid, $4::uuid, -10, 'USD')`,
          [
            acmeId,
            applied.value.transactionId,
            seeded.ledgerAccounts.cashUsd.id,
            seeded.ledgerAccounts.revUsd.id,
          ],
        ),
      ).rejects.toSatisfy(
        (err: unknown) =>
          isPgDatabaseError(err) &&
          err.code === "23514" &&
          err.constraint === "ledger_entries_tx_sealed",
      );

      // 7c. Composite currency FK rejects posting EUR leg to USD account!
      await rawConn.query("BEGIN");
      const badTx = await rawConn.query<{ readonly id: string }>(
        `INSERT INTO public.ledger_transactions (tenant_id, description, entry_count, recorded_by_user_id)
         VALUES ($1::uuid, 'Bad currency', 2, $2::uuid) RETURNING id::text AS id`,
        [acmeId, aliceId],
      );
      await expect(
        rawConn.query(
          `INSERT INTO public.ledger_entries (tenant_id, transaction_id, account_id, amount_minor, currency)
           VALUES
             ($1::uuid, $2::uuid, $3::uuid, 10, 'EUR'),
             ($1::uuid, $2::uuid, $4::uuid, -10, 'EUR')`,
          [
            acmeId,
            badTx.rows[0]?.id,
            seeded.ledgerAccounts.cashUsd.id,
            seeded.ledgerAccounts.cashEur.id,
          ],
        ),
      ).rejects.toSatisfy(
        (err: unknown) =>
          isPgDatabaseError(err) &&
          err.code === "23503" &&
          err.constraint === "ledger_entries_account_currency_fk",
      );
      await rawConn.query("ROLLBACK");

      // 7d. Archived account guard rejects raw insert!
      await rawConn.query("BEGIN");
      const archTx = await rawConn.query<{ readonly id: string }>(
        `INSERT INTO public.ledger_transactions (tenant_id, description, entry_count, recorded_by_user_id)
         VALUES ($1::uuid, 'Archived acc', 2, $2::uuid) RETURNING id::text AS id`,
        [acmeId, aliceId],
      );
      await expect(
        rawConn.query(
          `INSERT INTO public.ledger_entries (tenant_id, transaction_id, account_id, amount_minor, currency)
           VALUES
             ($1::uuid, $2::uuid, $3::uuid, 10, 'USD'),
             ($1::uuid, $2::uuid, $4::uuid, -10, 'USD')`,
          [
            acmeId,
            archTx.rows[0]?.id,
            seeded.ledgerAccounts.archivedAcc.id,
            seeded.ledgerAccounts.revUsd.id,
          ],
        ),
      ).rejects.toSatisfy(
        (err: unknown) =>
          isPgDatabaseError(err) &&
          err.code === "23514" &&
          err.constraint === "ledger_entries_archived_account",
      );
      await rawConn.query("ROLLBACK");
    } finally {
      rawConn.release();
    }
  });

  it("W4, W5 & W6: enforces credit caps, export sealing, OCC StaleVersion, patch semantics, position swaps, foreign line-id ban, and MERGE/3-step parity", async () => {
    ctx = await openTestDatabase("w4_w5_w6_proposals");
    const seeded = await seedScenario(ctx.migrator, {
      users: { alice: { email: "alice@example.com", name: "Alice" } },
      tenants: {
        acme: {
          name: "Acme",
          createdByKey: "alice",
          members: [{ userKey: "alice", role: "owner" }],
        },
      },
      proposals: {
        draftA: {
          tenantKey: "acme",
          customerCode: "CUST-A",
          title: "Draft Proposal A",
          notes: "Initial notes",
          status: "draft",
          createdByKey: "alice",
          lines: [
            { position: 1, description: "Line One", qtyFixed4: 10_000n, unitPriceMinor: 6_000n },
            { position: 2, description: "Line Two", qtyFixed4: 10_000n, unitPriceMinor: 4_000n },
          ],
        },
        draftB: {
          tenantKey: "acme",
          customerCode: "CUST-B",
          title: "Other Proposal B",
          status: "draft",
          createdByKey: "alice",
          lines: [
            {
              position: 1,
              description: "Foreign Line",
              qtyFixed4: 10_000n,
              unitPriceMinor: 1_000n,
            },
          ],
        },
        approvedP: {
          tenantKey: "acme",
          customerCode: "CUST-C",
          title: "Approved Deal",
          status: "approved",
          createdByKey: "alice",
          lines: [
            { position: 1, description: "Locked", qtyFixed4: 10_000n, unitPriceMinor: 5_000n },
          ],
        },
      },
    });

    const acmeId = seeded.tenants.acme.id;
    const aliceId = seeded.users.alice.id;
    const propA = seeded.proposals.draftA;
    const line1Id = propA.lineIds[0];
    const line2Id = propA.lineIds[1];
    const foreignLineId = seeded.proposals.draftB.lineIds[0];
    expect(line1Id).toBeDefined();
    expect(line2Id).toBeDefined();
    expect(foreignLineId).toBeDefined();
    if (line1Id === undefined || line2Id === undefined || foreignLineId === undefined) return;

    // 1. W6 empty patch -> succeeds without bumping version or clobbering notes.
    const emptyPatch = await ctx.oracle.editDraftProposal({
      tenantId: acmeId,
      userId: aliceId,
      proposalId: propA.id,
      expectedVersion: 1,
    });
    expect(emptyPatch.status).toBe("applied");
    if (emptyPatch.status === "applied") {
      expect(emptyPatch.value.version).toBe(1);
      expect(emptyPatch.value.notes).toBe("Initial notes");
    }

    // 2. W6 foreign line-id injection -> rejected InvalidInput (zero mutation).
    const injected = await ctx.oracle.editDraftProposal({
      tenantId: acmeId,
      userId: aliceId,
      proposalId: propA.id,
      expectedVersion: 1,
      lines: [
        {
          id: foreignLineId,
          position: 1,
          description: "Stolen line",
          qtyFixed4: 10_000n,
          unitPriceMinor: 5_000n,
        },
      ],
    });
    expect(injected.status).toBe("rejected");
    if (injected.status === "rejected") {
      expect(injected.reason.kind).toBe("InvalidInput");
    }

    // 3. W6 position swap (line1: 1->2, line2: 2->1) + add line3 + clear notes via explicit null (MERGE mode)!
    const swapped = await ctx.oracle.editDraftProposal({
      tenantId: acmeId,
      userId: aliceId,
      proposalId: propA.id,
      expectedVersion: 1,
      notes: null,
      reconcileMode: "merge",
      lines: [
        {
          id: line2Id,
          position: 1,
          description: "Line Two Moved First",
          qtyFixed4: 10_000n,
          unitPriceMinor: 4_000n,
        },
        {
          id: line1Id,
          position: 2,
          description: "Line One Moved Second",
          qtyFixed4: 10_000n,
          unitPriceMinor: 6_000n,
        },
        { position: 3, description: "Brand New Line", qtyFixed4: 10_000n, unitPriceMinor: 2_000n },
      ],
    });
    expect(swapped.status).toBe("applied");
    if (swapped.status === "applied") {
      expect(swapped.value.version).toBe(2);
      expect(swapped.value.notes).toBeNull();
      expect(swapped.value.totalMinor).toBe(12_000n);
      expect(swapped.value.lineCount).toBe(3);
    }

    // 4. W6 stale version -> StaleVersion!
    const stale = await ctx.oracle.editDraftProposal({
      tenantId: acmeId,
      userId: aliceId,
      proposalId: propA.id,
      expectedVersion: 1,
      title: "Stale edit",
    });
    expect(stale.status).toBe("rejected");
    if (stale.status === "rejected") {
      expect(stale.reason).toEqual({ kind: "StaleVersion", expected: 1, current: 2 });
    }

    // 5. W4 canIssueCreditAdjustment + issueCreditAdjustment + idempotent replay + cap rejection.
    const canCredit = await ctx.oracle.canIssueCreditAdjustment({
      tenantId: acmeId,
      userId: aliceId,
      proposalId: propA.id,
    });
    expect(canCredit.status).toBe("ok");
    if (canCredit.status === "ok") {
      expect(canCredit.value).toEqual({ allowed: true, remainingCreditMinor: 12_000n });
    }

    const canCreditApproved = await ctx.oracle.canIssueCreditAdjustment({
      tenantId: acmeId,
      userId: aliceId,
      proposalId: seeded.proposals.approvedP.id,
    });
    expect(canCreditApproved.status).toBe("ok");
    if (canCreditApproved.status === "ok") {
      expect(canCreditApproved.value).toEqual({
        allowed: false,
        remainingCreditMinor: 0n,
        reason: "proposalNotCreditable",
      });
    }

    const credit1 = await ctx.oracle.issueCreditAdjustment({
      tenantId: acmeId,
      userId: aliceId,
      proposalId: propA.id,
      amountMinor: 8_000n,
      reason: "Volume rebate",
      idempotencyKey: "cred-1",
    });
    expect(credit1.status).toBe("applied");

    const credit1Replay = await ctx.oracle.issueCreditAdjustment({
      tenantId: acmeId,
      userId: aliceId,
      proposalId: propA.id,
      amountMinor: 8_000n,
      reason: "Volume rebate",
      idempotencyKey: "cred-1",
    });
    expect(credit1Replay.status).toBe("replayed");

    // W6 reducing totalMinor below active creditedMinor (8_000) via three-step mode -> rejected!
    const belowCredited = await ctx.oracle.editDraftProposal({
      tenantId: acmeId,
      userId: aliceId,
      proposalId: propA.id,
      expectedVersion: 2,
      reconcileMode: "three-step",
      lines: [
        {
          id: line1Id,
          position: 1,
          description: "Too small",
          qtyFixed4: 10_000n,
          unitPriceMinor: 5_000n,
        },
      ],
    });
    expect(belowCredited.status).toBe("rejected");
    if (belowCredited.status === "rejected") {
      expect(belowCredited.reason).toMatchObject({
        kind: "GuardFailed",
        guard: "belowCreditedAmount",
      });
    }

    // W6 three-step mode deleting line2 & line3 while keeping totalMinor >= 8_000 succeeds cleanly!
    const threeStepOk = await ctx.oracle.editDraftProposal({
      tenantId: acmeId,
      userId: aliceId,
      proposalId: propA.id,
      expectedVersion: 2,
      reconcileMode: "three-step",
      lines: [
        {
          id: line1Id,
          position: 1,
          description: "Consolidated",
          qtyFixed4: 10_000n,
          unitPriceMinor: 9_000n,
        },
      ],
    });
    expect(threeStepOk.status).toBe("applied");
    if (threeStepOk.status === "applied") {
      expect(threeStepOk.value.version).toBe(3);
      expect(threeStepOk.value.lineCount).toBe(1);
      expect(threeStepOk.value.totalMinor).toBe(9_000n);
    }

    // 6. W5 seal export batch + second seal returns nothingToSeal + post-seal append blocked by DB trigger!
    const batch = await ctx.oracle.sealExportBatch({
      tenantId: acmeId,
      userId: aliceId,
      batchCode: "BATCH-001",
      idempotencyKey: "seal-1",
    });
    expect(batch.status).toBe("applied");
    if (batch.status !== "applied") return;
    expect(batch.value.itemCount).toBe(1);
    expect(batch.value.totalAmountMinor).toBe(8_000n);

    const nothingLeft = await ctx.oracle.sealExportBatch({
      tenantId: acmeId,
      userId: aliceId,
      batchCode: "BATCH-002",
    });
    expect(nothingLeft.status).toBe("rejected");
    if (nothingLeft.status === "rejected") {
      expect(nothingLeft.reason).toMatchObject({ kind: "GuardFailed", guard: "nothingToSeal" });
    }

    // Create a fresh credit and try to append it to the ALREADY-SEALED batch -> DB trigger blocks!
    const credit2 = await ctx.oracle.issueCreditAdjustment({
      tenantId: acmeId,
      userId: aliceId,
      proposalId: propA.id,
      amountMinor: 500n,
      reason: "Late credit",
    });
    expect(credit2.status).toBe("applied");
    if (credit2.status !== "applied") return;

    await expect(
      ctx.migrator.query(
        `INSERT INTO public.export_batch_items (tenant_id, export_batch_id, credit_adjustment_id)
         VALUES ($1::uuid, $2::uuid, $3::uuid)`,
        [acmeId, batch.value.batchId, credit2.value.adjustmentId],
      ),
    ).rejects.toSatisfy(
      (err: unknown) =>
        isPgDatabaseError(err) &&
        err.code === "23514" &&
        err.constraint === "export_batch_items_batch_sealed",
    );
  });
});
