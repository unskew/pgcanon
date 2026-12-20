/**
 * Core invariant: Measures real empirical `envelopeRoundTrips`, `bodyRoundTrips`,
 * LOC, and `tsc --noEmit` latency across all 4 Rosetta baselines against live
 * PostgreSQL 18.7 for `docs/ROSETTA-REPORT.md`.
 */

import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { type AntiTodoPort, seedScenario } from "@pgcanon/example-anti-todo";
import { createPgDriver, type PgInstant, type RoundTripMetrics } from "@pgcanon/kernel";
import {
  cloneTemplateDatabase,
  ensurePg18Cluster,
  prepareTemplateDatabase,
} from "@pgcanon/kernel/testing";
import { createClassicOrmBaseline } from "@pgcanon/rosetta-classic-orm";
import { createDrizzleBaseline } from "@pgcanon/rosetta-drizzle";
import { createPgCanonBaseline } from "@pgcanon/rosetta-pgcanon";
import { createRawPgBaseline } from "@pgcanon/rosetta-raw-pg";

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
function findRepoRoot(start: string): string {
  let cur = start;
  for (let i = 0; i < 8; i++) {
    if (existsSync(resolve(cur, "pnpm-workspace.yaml"))) return cur;
    cur = dirname(cur);
  }
  return resolve(start, "../../..");
}
const REPO_ROOT = findRepoRoot(THIS_DIR);
const SQL_DIR = resolve(REPO_ROOT, "examples/anti-todo/sql");

type BaselineName = "classic-orm" | "drizzle-triggers" | "raw-pg" | "pgcanon";

async function measureBaseline(
  baseline: BaselineName,
  adminUrl: string,
  templateName: string,
): Promise<Record<string, RoundTripMetrics>> {
  const dbName = `pgc_bench_${baseline.replaceAll("-", "_")}_${process.pid}`;
  const clone = await cloneTemplateDatabase(
    { adminUrl, templateName, connectRoles: ["migrator", "app_web", "app_worker"] },
    dbName,
  );
  const webUrl = clone.urlFor("app_web", "pgcanon_app_web");
  const workerUrl = clone.urlFor("app_worker", "pgcanon_app_worker");
  const web = createPgDriver({ connectionString: webUrl, max: 6 });
  const worker = createPgDriver({ connectionString: workerUrl, max: 6 });
  const migrator = createPgDriver({
    connectionString: clone.urlFor("migrator", "pgcanon_migrator"),
    max: 4,
  });

  let port: AntiTodoPort;
  let closeFn: (() => Promise<void>) | undefined;
  if (baseline === "pgcanon") port = createPgCanonBaseline({ web, worker });
  else if (baseline === "raw-pg") port = createRawPgBaseline({ web, worker });
  else if (baseline === "drizzle-triggers") {
    const h = createDrizzleBaseline({ webUrl, workerUrl });
    port = h.port;
    closeFn = () => h.close();
  } else {
    const h = await createClassicOrmBaseline({ webUrl, workerUrl });
    port = h.port;
    closeFn = () => h.close();
  }

  try {
    const seeded = await seedScenario(migrator, {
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
          title: "Bench",
          notes: "Note",
          status: "draft",
          createdByKey: "alice",
          shareToken: "bench-share-1",
          lines: [
            { position: 1, description: "A", qtyFixed4: 10_000n, unitPriceMinor: 1_000n },
            { position: 2, description: "B", qtyFixed4: 10_000n, unitPriceMinor: 2_000n },
          ],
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

    const recordMetrics = <
      T extends { readonly status: string; readonly metrics: RoundTripMetrics },
    >(
      op: string,
      res: T,
      expected: T["status"],
    ): RoundTripMetrics => {
      if (res.status !== expected) {
        throw new Error(
          `Benchmark baseline "${baseline}" op "${op}" expected status "${expected}", got "${res.status}": ${JSON.stringify(res, (_k, v: unknown) => (typeof v === "bigint" ? v.toString() : v))}`,
        );
      }
      return res.metrics;
    };

    const inv = await port.createInvitation({
      tenantId: acmeId,
      actorUserId: aliceId,
      email: "carol@example.com",
      role: "member",
      token: "bench-inv-1",
      expiresAt: "2099-01-01T00:00:00.000000Z" as PgInstant,
    });
    recordMetrics("createInvitation", inv, "applied");

    const out: Record<string, RoundTripMetrics> = {};
    out["W0"] = recordMetrics(
      "W0",
      await port.createTenant({ userId: aliceId, name: "New" }),
      "applied",
    );
    out["W1"] = recordMetrics(
      "W1",
      await port.changeMemberRole({
        tenantId: acmeId,
        actorUserId: aliceId,
        targetUserId: bobId,
        newRole: "member",
      }),
      "applied",
    );
    out["W2_preview"] = recordMetrics(
      "W2_preview",
      await port.previewAcceptInvitation({ userId: carolId, token: "bench-inv-1" }),
      "applied",
    );
    out["W2_apply"] = recordMetrics(
      "W2_apply",
      await port.acceptInvitation({ userId: carolId, token: "bench-inv-1" }),
      "applied",
    );
    out["W3"] = recordMetrics(
      "W3",
      await port.postLedgerTransaction({
        scope: { kind: "tenant", tenantId: acmeId, userId: aliceId },
        description: "Bench needle tx",
        idempotencyKey: "bench-idem-1",
        legs: [
          { accountId: cashId, amountMinor: 500n, currency: "USD" },
          { accountId: revId, amountMinor: -500n, currency: "USD" },
        ],
      }),
      "applied",
    );
    out["W4"] = recordMetrics(
      "W4",
      await port.issueCreditAdjustment({
        tenantId: acmeId,
        userId: aliceId,
        proposalId: p1.id,
        amountMinor: 500n,
        reason: "Credit",
      }),
      "applied",
    );
    out["W5"] = recordMetrics(
      "W5",
      await port.sealExportBatch({ tenantId: acmeId, userId: aliceId, batchCode: "BENCH-1" }),
      "applied",
    );
    out["W6"] = recordMetrics(
      "W6",
      await port.editDraftProposal({
        tenantId: acmeId,
        userId: aliceId,
        proposalId: p1.id,
        expectedVersion: 1,
        notes: null,
        lines: [
          {
            id: p1.lineIds[1] ?? "",
            position: 1,
            description: "B2",
            qtyFixed4: 10_000n,
            unitPriceMinor: 2_000n,
          },
          {
            id: p1.lineIds[0] ?? "",
            position: 2,
            description: "A2",
            qtyFixed4: 10_000n,
            unitPriceMinor: 1_000n,
          },
        ],
      }),
      "applied",
    );
    out["R1"] = recordMetrics(
      "R1",
      await port.getProposalDetail({ tenantId: acmeId, userId: aliceId, proposalId: p1.id }),
      "ok",
    );
    out["R2"] = recordMetrics("R2", await port.getSharedProposal({ token: "bench-share-1" }), "ok");
    out["R3"] = recordMetrics("R3", await port.listUserWorkspaces({ userId: aliceId }), "ok");
    out["R4"] = recordMetrics(
      "R4",
      await port.exploreLedger({
        tenantId: acmeId,
        userId: aliceId,
        searchQuery: "needle",
        limit: 10,
      }),
      "ok",
    );
    out["R5_overview"] = recordMetrics(
      "R5_overview",
      await port.readTenantSystemOverview({ tenantId: acmeId, actor: "ops", reason: "bench" }),
      "ok",
    );
    return out;
  } finally {
    await closeFn?.();
    await Promise.all([web.close(), worker.close(), migrator.close()]);
    await clone.drop();
  }
}

export interface RosettaBenchmarkReport {
  readonly roundTrips: Record<string, Record<string, RoundTripMetrics>>;
  readonly tscStats: Record<
    string,
    { readonly checkTime: string; readonly totalTime: string; readonly instantiations: string }
  >;
}

export async function collectRosettaMetrics(): Promise<RosettaBenchmarkReport> {
  const cluster = await ensurePg18Cluster();
  try {
    const [sql0001, sql0002, sql0003, sql0004] = await Promise.all([
      readFile(resolve(SQL_DIR, "0001_roles_and_helpers.sql"), "utf8"),
      readFile(resolve(SQL_DIR, "0002_tenancy_and_system.sql"), "utf8"),
      readFile(resolve(SQL_DIR, "0003_ledger_and_receipts.sql"), "utf8"),
      readFile(resolve(SQL_DIR, "0004_proposals_and_credits.sql"), "utf8"),
    ]);
    const tpl = await prepareTemplateDatabase({
      adminUrl: cluster.adminUrl,
      templateName: `pgc_ros_bench_tpl_${process.pid}`,
      migratorPassword: "pgcanon_migrator",
      connectRoles: ["migrator", "app_web", "app_worker"],
      migrations: [
        { name: "0001_roles_and_helpers.sql", sql: sql0001, runAs: "admin" },
        { name: "0002_tenancy_and_system.sql", sql: sql0002, runAs: "admin" },
        { name: "0003_ledger_and_receipts.sql", sql: sql0003, runAs: "admin" },
        { name: "0004_proposals_and_credits.sql", sql: sql0004, runAs: "admin" },
      ],
    });
    try {
      const baselines: readonly BaselineName[] = [
        "classic-orm",
        "drizzle-triggers",
        "raw-pg",
        "pgcanon",
      ];
      const results: Record<string, Record<string, RoundTripMetrics>> = {};
      for (const b of baselines) {
        results[b] = await measureBaseline(b, cluster.adminUrl, tpl.templateName);
      }

      // Measure uncached tsc --noEmit check time per baseline package
      const tscStats: Record<
        string,
        { readonly checkTime: string; readonly totalTime: string; readonly instantiations: string }
      > = {};
      for (const [b, rel] of [
        ["classic-orm", "rosetta/classic-orm/tsconfig.json"],
        ["drizzle-triggers", "rosetta/drizzle-triggers/tsconfig.json"],
        ["raw-pg", "rosetta/raw-pg/tsconfig.json"],
        ["pgcanon", "rosetta/pgcanon/tsconfig.json"],
        ["examples/anti-todo", "examples/anti-todo/tsconfig.json"],
      ] as const) {
        const out = execFileSync(
          resolve(REPO_ROOT, "node_modules/.bin/tsc"),
          [
            "-p",
            resolve(REPO_ROOT, rel),
            "--composite",
            "false",
            "--incremental",
            "false",
            "--noEmit",
            "--extendedDiagnostics",
          ],
          { encoding: "utf8" },
        );
        tscStats[b] = {
          checkTime: /Check time:\s+([\d.]+s)/.exec(out)?.[1] ?? "?",
          totalTime: /Total time:\s+([\d.]+s)/.exec(out)?.[1] ?? "?",
          instantiations: /Instantiations:\s+(\d+)/.exec(out)?.[1] ?? "?",
        };
      }

      return { roundTrips: results, tscStats };
    } finally {
      await tpl.drop();
    }
  } finally {
    await cluster.stop();
  }
}
