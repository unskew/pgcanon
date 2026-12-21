/**
 * Core invariant: Proves live Drizzle ORM 0.45.4 interoperability directly
 * inside `withScope(driver, scope, options, async (tx) => ...)` using
 * `drizzle(tx.pgClient, { schema: drizzleSchema })` — exercising
 * relational queries (`rowMode: "array"`), RLS isolation, keyed idempotency,
 * `onConstraint` mapping, `preview: true` rollback, pre-committed `asSystem`
 * audits, and blocking manual Drizzle `COMMIT` / `db.transaction()`.
 */

import { randomUUID } from "node:crypto";
import { seedScenario } from "@pgcanon/example-anti-todo";
import { type ClonedDatabaseHandle, cloneTemplateDatabase } from "@pgcanon/kernel/pgtest";
import {
  asSystem,
  asTenant,
  codecs,
  createPgDriver,
  isPgCanonInvariantError,
  outputShape,
  type PgDriver,
  type ReadTraceEvent,
  withScope,
} from "@pgcanon/kernel/tx";
import { eq, sql } from "drizzle-orm";
import { drizzle } from "drizzle-orm/node-postgres";
import { afterEach, describe, expect, inject, it } from "vitest";
import { drizzleSchema } from "../src/schema.js";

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

const BIG_PRICE = 9007199254740993n; // 2^53 + 1
let cloneCounter = 0;

interface DrizzleHarness {
  readonly clone: ClonedDatabaseHandle;
  readonly web: PgDriver;
  readonly worker: PgDriver;
  readonly migrator: PgDriver;
  readonly acmeId: string;
  readonly betaId: string;
  readonly aliceId: string;
  readonly bobId: string;
  readonly acmeProposalId: string;
  readonly betaProposalId: string;
  cleanup(): Promise<void>;
}

function mustId(value: string | undefined, label: string): string {
  if (value === undefined) {
    throw new Error(`Missing seeded ID for ${label}`);
  }
  return value;
}

async function openDrizzleHarness(label: string): Promise<DrizzleHarness> {
  const cfg = inject("pgTestConfig");
  cloneCounter += 1;
  const clone = await cloneTemplateDatabase(
    {
      adminUrl: cfg.adminUrl,
      templateName: cfg.templateName,
      connectRoles: ["migrator", "app_web", "app_worker"],
    },
    `pgc_wsd_${label}_${process.pid}_${cloneCounter}`,
  );
  const web = createPgDriver({
    connectionString: clone.urlFor("app_web", "pgcanon_app_web"),
    max: 4,
    applicationName: "with_scope_drizzle_web",
  });
  const worker = createPgDriver({
    connectionString: clone.urlFor("app_worker", "pgcanon_app_worker"),
    max: 4,
    applicationName: "with_scope_drizzle_worker",
  });
  const migrator = createPgDriver({
    connectionString: clone.urlFor("migrator", "pgcanon_migrator"),
    max: 4,
    applicationName: "with_scope_drizzle_migrator",
  });

  const seeded = await seedScenario(migrator, {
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
    proposals: {
      acmeProp: {
        tenantKey: "acme",
        customerCode: "ACME-01",
        title: "Acme Drizzle Proposal",
        status: "draft",
        createdByKey: "alice",
        lines: [
          {
            position: 1,
            description: "Platform Core",
            qtyFixed4: 10_000n,
            unitPriceMinor: BIG_PRICE,
          },
          {
            position: 2,
            description: "Support",
            qtyFixed4: 10_000n,
            unitPriceMinor: 500n,
          },
        ],
      },
      betaProp: {
        tenantKey: "beta",
        customerCode: "BETA-01",
        title: "Beta Secret Proposal",
        status: "draft",
        createdByKey: "bob",
        lines: [
          {
            position: 1,
            description: "Beta Line",
            qtyFixed4: 10_000n,
            unitPriceMinor: 250n,
          },
        ],
      },
    },
  });

  return {
    clone,
    web,
    worker,
    migrator,
    acmeId: mustId(seeded.tenants["acme"]?.id, "acme"),
    betaId: mustId(seeded.tenants["beta"]?.id, "beta"),
    aliceId: mustId(seeded.users["alice"]?.id, "alice"),
    bobId: mustId(seeded.users["bob"]?.id, "bob"),
    acmeProposalId: mustId(seeded.proposals["acmeProp"]?.id, "acmeProp"),
    betaProposalId: mustId(seeded.proposals["betaProp"]?.id, "betaProp"),
    async cleanup(): Promise<void> {
      await Promise.allSettled([web.close(), worker.close(), migrator.close()]);
      await clone.drop();
    },
  };
}

async function expectInvariantCode(fn: () => Promise<unknown>, code: string): Promise<void> {
  try {
    await fn();
    expect.unreachable(`Expected PgCanonInvariantError(${code})`);
  } catch (err) {
    expect(isPgCanonInvariantError(err) && err.code === code, `Got: ${String(err)}`).toBe(true);
  }
}

describe("Slice B — Live Drizzle 0.45.4 inside withScope", () => {
  let harness: DrizzleHarness | undefined;

  afterEach(async () => {
    if (harness !== undefined) {
      await harness.cleanup();
      harness = undefined;
    }
  });

  it("runs Drizzle RQB (rowMode: array) with RLS isolation and lossless bigint inside asTenant", async () => {
    const h = await openDrizzleHarness("rqb_rls");
    harness = h;

    const ownRes = await withScope(
      h.web,
      asTenant(h.acmeId, h.aliceId),
      { operation: "drizzle.rqb_own", accessMode: "READ ONLY" },
      async (tx) => {
        const db = drizzle(tx.pgClient, { schema: drizzleSchema });
        return await db.query.proposals.findFirst({
          where: eq(drizzleSchema.proposals.id, h.acmeProposalId),
          with: {
            lines: {
              orderBy: (l, { asc }) => [asc(l.position)],
              extras: (cols, { sql: rqbSql }) => ({
                // Drizzle RQB serializes nested rows via json_build_array + JS JSON.parse,
                // so int8 > 2^53 - 1 requires ::text casts in extras (matching Rosetta reads.ts).
                unitPriceMinorText: rqbSql<string>`${cols.unitPriceMinor}::text`.as(
                  "unit_price_minor_text",
                ),
              }),
            },
          },
        });
      },
    );
    expect(ownRes.status).toBe("applied");
    if (ownRes.status === "applied") {
      expect(ownRes.value?.title).toBe("Acme Drizzle Proposal");
      expect(ownRes.value?.totalMinor).toBe(BIG_PRICE + 500n);
      expect(ownRes.value?.lines).toHaveLength(2);
      expect(ownRes.value?.lines[0]?.unitPriceMinorText).toBe(BIG_PRICE.toString());
      expect(ownRes.value?.lines[1]?.description).toBe("Support");
    }

    // Cross-tenant query returns undefined under PostgreSQL RLS ceiling.
    const crossRes = await withScope(
      h.web,
      asTenant(h.acmeId, h.aliceId),
      { operation: "drizzle.rqb_cross", accessMode: "READ ONLY" },
      async (tx) => {
        const db = drizzle(tx.pgClient, { schema: drizzleSchema });
        return await db.query.proposals.findFirst({
          where: eq(drizzleSchema.proposals.id, h.betaProposalId),
          with: { lines: true },
        });
      },
    );
    expect(crossRes.status).toBe("applied");
    if (crossRes.status === "applied") {
      expect(crossRes.value).toBeUndefined();
    }
  });

  it("supports Drizzle insert/update with keyed idempotency replay, onConstraint mapping, and preview rollback", async () => {
    const h = await openDrizzleHarness("writes");
    harness = h;
    const batchShape = outputShape({
      batchId: codecs.uuid,
      batchCode: codecs.text,
      proposalTitle: codecs.text,
    });
    let bodyRuns = 0;

    const createAndRename = (batchCode: string, nextTitle: string, key: string) =>
      withScope(
        h.web,
        asTenant(h.acmeId, h.aliceId),
        {
          operation: "drizzle.batch_and_rename",
          idempotency: () => ({
            key,
            canonicalInput: { batchCode, nextTitle },
          }),
          output: batchShape,
          onConstraint: {
            export_batches_tenant_code_unique: "DUPLICATE_BATCH_CODE",
            proposals_title_nonempty: "EMPTY_TITLE",
          },
        },
        async (tx) => {
          bodyRuns += 1;
          const db = drizzle(tx.pgClient, { schema: drizzleSchema });
          const inserted = await db
            .insert(drizzleSchema.exportBatches)
            .values({
              tenantId: h.acmeId,
              id: randomUUID(),
              batchCode,
              createdBy: h.aliceId,
              createdAt: sql`pg_catalog.now()`,
            })
            .returning({
              id: drizzleSchema.exportBatches.id,
              batchCode: drizzleSchema.exportBatches.batchCode,
            });
          const updated = await db
            .update(drizzleSchema.proposals)
            .set({ title: nextTitle, updatedAt: sql`pg_catalog.now()` })
            .where(eq(drizzleSchema.proposals.id, h.acmeProposalId))
            .returning({ title: drizzleSchema.proposals.title });

          const batchRow = inserted[0];
          const propRow = updated[0];
          if (batchRow === undefined || propRow === undefined) {
            throw new Error("Expected RETURNING rows from Drizzle insert/update");
          }
          return {
            batchId: batchRow.id,
            batchCode: batchRow.batchCode,
            proposalTitle: propRow.title,
          };
        },
      );

    // Apply once.
    const first = await createAndRename("BATCH-001", "Renamed By Drizzle", "drz-k1");
    expect(first.status).toBe("applied");
    if (first.status !== "applied") return;
    expect(first.replayed).toBe(false);
    expect(first.value.proposalTitle).toBe("Renamed By Drizzle");
    expect(bodyRuns).toBe(1);

    // Replay returns identical outcome without re-running Drizzle callback.
    const replay = await createAndRename("BATCH-001", "Renamed By Drizzle", "drz-k1");
    expect(replay.status).toBe("applied");
    if (replay.status !== "applied") return;
    expect(replay.replayed).toBe(true);
    expect(replay.value).toEqual(first.value);
    expect(bodyRuns).toBe(1);

    // Duplicate batch_code maps via onConstraint (23505).
    const dup = await createAndRename("BATCH-001", "Another Title", "drz-k2");
    expect(dup.status).toBe("rejected");
    if (dup.status === "rejected" && dup.reason.kind === "ConstraintViolation") {
      expect(dup.reason).toMatchObject({
        kind: "ConstraintViolation",
        code: "DUPLICATE_BATCH_CODE",
        constraint: "export_batches_tenant_code_unique",
      });
      expect(dup.reason.cause).toBeDefined();
    } else {
      expect.unreachable("expected ConstraintViolation");
    }

    // Blank title maps via onConstraint (23514).
    const blank = await createAndRename("BATCH-002", "   ", "drz-k3");
    expect(blank.status).toBe("rejected");
    if (blank.status === "rejected" && blank.reason.kind === "ConstraintViolation") {
      expect(blank.reason).toMatchObject({
        kind: "ConstraintViolation",
        code: "EMPTY_TITLE",
        constraint: "proposals_title_nonempty",
      });
      expect(blank.reason.cause).toBeDefined();
    } else {
      expect.unreachable("expected ConstraintViolation");
    }

    // Preview rolls back Drizzle UPDATE cleanly.
    const prev = await withScope(
      h.web,
      asTenant(h.acmeId, h.aliceId),
      { operation: "drizzle.preview_update", preview: true },
      async (tx) => {
        const db = drizzle(tx.pgClient, { schema: drizzleSchema });
        const rows = await db
          .update(drizzleSchema.proposals)
          .set({ title: "Preview Only Title", updatedAt: sql`pg_catalog.now()` })
          .where(eq(drizzleSchema.proposals.id, h.acmeProposalId))
          .returning({ title: drizzleSchema.proposals.title });
        return rows[0]?.title;
      },
    );
    expect(prev.status).toBe("previewed");
    if (prev.status === "previewed") {
      expect(prev.value).toBe("Preview Only Title");
    }
    const persisted = await h.migrator.query<{ readonly title: string }>(
      "SELECT title FROM public.proposals WHERE id = $1::uuid",
      [h.acmeProposalId],
    );
    expect(persisted.rows[0]?.title).toBe("Renamed By Drizzle");
  });

  it("reads under asSystem READ ONLY with committed audit and blocks Drizzle COMMIT / db.transaction", async () => {
    const h = await openDrizzleHarness("system_and_txctl");
    harness = h;

    const sysRes = await withScope(
      h.worker,
      asSystem("support-agent", h.betaId, "verify beta proposal"),
      { operation: "drizzle.system_read", accessMode: "READ ONLY" },
      async (tx) => {
        const db = drizzle(tx.pgClient, { schema: drizzleSchema });
        const found = await db.query.proposals.findFirst({
          where: eq(drizzleSchema.proposals.id, h.betaProposalId),
          with: { lines: true },
        });
        return { auditId: tx.auditId, title: found?.title, lineCount: found?.lines.length ?? 0 };
      },
    );
    expect(sysRes.status).toBe("applied");
    if (sysRes.status === "applied") {
      expect(sysRes.value.title).toBe("Beta Secret Proposal");
      expect(sysRes.value.lineCount).toBe(1);
      const audit = await h.migrator.query<{ readonly actor: string; readonly reason: string }>(
        "SELECT actor, reason FROM public.system_access_log WHERE id = $1::uuid",
        [sysRes.value.auditId],
      );
      expect(audit.rows[0]).toEqual({ actor: "support-agent", reason: "verify beta proposal" });
    }

    // Real Drizzle `db.execute(sql`COMMIT`)` is blocked.
    await expectInvariantCode(
      () =>
        withScope(
          h.web,
          asTenant(h.acmeId, h.aliceId),
          { operation: "drizzle.block_commit" },
          async (tx) => {
            const db = drizzle(tx.pgClient, { schema: drizzleSchema });
            await db.execute(sql`COMMIT`);
          },
        ),
      "PGCANON_TX_CONTROL_FORBIDDEN",
    );

    // Real Drizzle `db.execute(sql`ABORT`)` and quoted `SET "role"` are blocked.
    await expectInvariantCode(
      () =>
        withScope(
          h.web,
          asTenant(h.acmeId, h.aliceId),
          { operation: "drizzle.block_abort" },
          async (tx) => {
            const db = drizzle(tx.pgClient, { schema: drizzleSchema });
            await db.execute(sql`ABORT`);
          },
        ),
      "PGCANON_TX_CONTROL_FORBIDDEN",
    );
    await expectInvariantCode(
      () =>
        withScope(
          h.web,
          asTenant(h.acmeId, h.aliceId),
          { operation: "drizzle.block_quoted_role" },
          async (tx) => {
            const db = drizzle(tx.pgClient, { schema: drizzleSchema });
            await db.execute(sql`SET "role" = 'postgres'`);
          },
        ),
      "PGCANON_TX_CONTROL_FORBIDDEN",
    );

    // onTrace redacts Drizzle query parameters so secrets never leak.
    const traces: ReadTraceEvent[] = [];
    const secretTitle = "super-secret-drizzle-param";
    await withScope(
      h.web,
      asTenant(h.acmeId, h.aliceId),
      {
        operation: "drizzle.redact_trace",
        accessMode: "READ ONLY",
        onTrace: (e) => traces.push(e),
      },
      async (tx) => {
        const db = drizzle(tx.pgClient, { schema: drizzleSchema });
        return await db
          .select({ id: drizzleSchema.proposals.id })
          .from(drizzleSchema.proposals)
          .where(eq(drizzleSchema.proposals.title, secretTitle));
      },
    );
    const bodyTraces = traces.filter((t) => t.phase === "body");
    expect(bodyTraces.length).toBeGreaterThan(0);
    for (const evt of bodyTraces) {
      expect(evt.redactedParams.every((p) => p === "[REDACTED]")).toBe(true);
      expect(JSON.stringify(evt.redactedParams)).not.toContain(secretTitle);
    }

    // Real Drizzle `db.transaction(...)` (issues BEGIN) is blocked.
    await expectInvariantCode(
      () =>
        withScope(
          h.web,
          asTenant(h.acmeId, h.aliceId),
          { operation: "drizzle.block_nested_tx" },
          async (tx) => {
            const db = drizzle(tx.pgClient, { schema: drizzleSchema });
            await db.transaction(async (inner) => {
              await inner.execute(sql`SELECT 1`);
            });
          },
        ),
      "PGCANON_TX_CONTROL_FORBIDDEN",
    );
  });
});
