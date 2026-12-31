/**
 * Core invariant: Verifies built `dist/` package `exports`, executable `+x` CLI
 * binaries, publish-grade `pnpm pack` tarballs (no `src/` or frozen AST leakage),
 * and external consumer TypeScript compilation (`strict: true`,
 * `noUncheckedIndexedAccess: true`, `exactOptionalPropertyTypes: false`) + ESM
 * execution across `@pgcanon/core`, `@pgcanon/tx`, `@pgcanon/verify`,
 * `@pgcanon/pgtest`, and `@pgcanon/kernel` — including zero-cast
 * `drizzle(tx.pgClient, { schema })`.
 */

import { execFile as execFileCallback } from "node:child_process";
import { constants as fsConstants } from "node:fs";
import { access, chmod, mkdir, mkdtemp, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { beforeAll, describe, expect, it } from "vitest";

const execFile = promisify(execFileCallback);

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(THIS_DIR, "../../..");
const PACKAGES_DIR = resolve(REPO_ROOT, "packages");
const TSC_BIN = resolve(REPO_ROOT, "node_modules/.bin/tsc");

describe("Built dist/ exports, pnpm pack tarballs, & consumer exactOptionalPropertyTypes: false soundness", () => {
  beforeAll(async () => {
    // Ensure fresh compiled dist/ and +x CLI bins across all 5 packages before consumer/pack checks.
    await execFile(TSC_BIN, ["-b", REPO_ROOT], { cwd: REPO_ROOT });
    await chmod(resolve(PACKAGES_DIR, "verify/dist/bin.js"), 0o755);
    await chmod(resolve(PACKAGES_DIR, "kernel/dist/bin.js"), 0o755);
  });

  it("typechecks and executes an external consumer across @pgcanon/{core,tx,verify,pgtest,kernel} with exactOptionalPropertyTypes: false and zero-cast Drizzle", async () => {
    const dir = await mkdtemp(join(tmpdir(), "pgcanon-consumer-"));
    try {
      const scopeDir = join(dir, "node_modules/@pgcanon");
      await mkdir(scopeDir, { recursive: true });
      for (const pkg of ["core", "tx", "verify", "pgtest", "kernel"]) {
        await symlink(resolve(PACKAGES_DIR, pkg), join(scopeDir, pkg), "dir");
      }
      await symlink(resolve(REPO_ROOT, "node_modules/pg"), join(dir, "node_modules/pg"), "dir");
      await symlink(
        resolve(REPO_ROOT, "node_modules/@types"),
        join(dir, "node_modules/@types"),
        "dir",
      );
      await symlink(
        resolve(REPO_ROOT, "examples/drizzle-starter/node_modules/drizzle-orm"),
        join(dir, "node_modules/drizzle-orm"),
        "dir",
      );

      await writeFile(
        join(dir, "package.json"),
        JSON.stringify({ name: "consumer-probe", private: true, type: "module" }),
        "utf8",
      );

      await writeFile(
        join(dir, "tsconfig.json"),
        JSON.stringify(
          {
            compilerOptions: {
              target: "ES2024",
              lib: ["ES2024"],
              module: "NodeNext",
              moduleResolution: "NodeNext",
              strict: true,
              noUncheckedIndexedAccess: true,
              exactOptionalPropertyTypes: false,
              verbatimModuleSyntax: true,
              skipLibCheck: true,
              noEmit: true,
            },
            include: ["consumer.ts"],
          },
          null,
          2,
        ),
        "utf8",
      );

      await writeFile(
        join(dir, "consumer.ts"),
        `import {
  asPgClient,
  asTenant,
  codecs,
  createPgDriver,
  defineCodec,
  nullableField,
  outputShape,
  type PgDriver,
  shape,
} from "@pgcanon/core";
import {
  acquireLocks,
  claimQueueBatch,
  completeQueueItem,
  defineQueue,
  planOverlayLockOrder,
  queueFromOverlay,
  withScope,
} from "@pgcanon/tx";
import {
  defineOverlay,
  diffCatalogSnapshots,
  emitBootstrapSql,
  verifyAgainstReference,
  verifyRuntimeContract,
} from "@pgcanon/verify";
import { runCli as runVerifyCli } from "@pgcanon/verify/cli";
import { findPgBouncerBinary, startPgBouncer } from "@pgcanon/pgtest";
import {
  classifyInsufficientPrivilege,
  col,
  type CompileCteOptions,
  compileEffect,
  createEffectBuilders,
  defineGraph,
  defineTable,
  type DerivedCanAnchorSpec,
  enterScopeOnConn,
  type PgQueryParseResult,
  type PreviewResult,
  type PreviewRunResult,
  type ReadFailure,
  toPrivilegeMisconfigError,
} from "@pgcanon/kernel";
import { drizzle } from "drizzle-orm/node-postgres";
import { pgTable, text, uuid } from "drizzle-orm/pg-core";

const notesTable = pgTable("notes", {
  tenantId: uuid("tenant_id").notNull(),
  id: uuid("id").notNull(),
  body: text("body").notNull(),
});
const drizzleSchema = { notes: notesTable };

const overlay = defineOverlay({
  tables: {
    notes: { scope: { kind: "tenant" }, lifecycle: { kind: "mutable" } },
    outbox: {
      scope: { kind: "sink" },
      lifecycle: {
        kind: "queue",
        retentionDays: 7,
        ageColumn: "created_at",
        mutableDeliveryColumns: ["status", "attempts", "available_at"],
        pruneFunction: "app.prune_outbox",
      },
    },
  },
  lockOrder: [["notes", "outbox"]],
  receipts: undefined,
});

const outboxQ = queueFromOverlay(overlay, "outbox", {
  primaryKey: ["tenant_id", "id"],
  columns: { tenant_id: codecs.uuid, id: codecs.uuid, status: codecs.text },
});
const customQ = defineQueue({
  table: "public.jobs",
  primaryKey: ["id"],
  columns: { id: codecs.uuid, status: codecs.text },
  mode: undefined,
});
const planned = planOverlayLockOrder(
  [{ kind: "rows", table: "notes", keys: [{ id: "01960000-0000-7000-8000-000000000020" }], keyCodecs: { id: codecs.uuid } }],
  overlay,
);

// Zero-cast Drizzle compilation proof under exactOptionalPropertyTypes: false!
async function checkZeroCastDrizzle(driver: PgDriver, tenantId: string, userId: string): Promise<void> {
  await withScope(
    driver,
    asTenant(tenantId, userId),
    { operation: "consumer.drizzle", maxRetries: undefined, lockTimeoutMs: undefined },
    async (tx) => {
      await acquireLocks(
        tx,
        [{ kind: "rows", table: "notes", keys: [{ id: tenantId }], keyCodecs: { id: codecs.uuid } }],
        overlay,
      );
      const db = drizzle(tx.pgClient, { schema: drizzleSchema });
      return await db.select().from(notesTable);
    },
  );
}

const notesCodec = defineCodec<string, string>({
  name: "consumer_text",
  pgType: "text",
  sqlExpr: (e: string) => e,
  sqlJsonExpr: (e: string) => e,
  decode: (raw: string) => raw,
  decodeJson: (raw: unknown) => String(raw),
  encode: (v: string) => v,
  toWire: (v: string) => v,
  fromWire: (w: unknown) => String(w),
});

const g = defineGraph({
  items: defineTable("items", {
    scope: { kind: "tenant" },
    lifecycle: { kind: "mutable" },
    columns: {
      tenant_id: col.uuid(),
      id: col.uuid().default(),
      title: col.text(),
      notes: col.text().nullable(),
      count: col.integer().default(),
    },
    primaryKey: ["tenant_id", "id"],
    grants: {
      app_web: { select: true, insert: true, update: ["title", "notes"] },
    },
    schema: undefined,
  }),
}).invariants([
  {
    kind: "counterOnAnchor",
    name: "items_cap",
    anchorTable: "items",
    counterColumn: "count",
    sourceTable: "items",
    ownerRole: "invariant_owner",
    triggerName: "trg_items_cap",
    constraintName: "items_cap_chk",
    readPredicateSql: "count >= 0",
    recomputeSql: "SELECT 0",
  },
]);

const fx = createEffectBuilders(g);
const tenantId = "01960000-0000-7000-8000-000000000010";
const userId = "01960000-0000-7000-8000-000000000001";
const itemId = "01960000-0000-7000-8000-000000000020";

const eff = fx.update(
  "items",
  { title: "Updated", notes: undefined },
  { id: itemId },
  { expectedVersion: undefined, returning: undefined },
);

const compiled = compileEffect(g, eff, asTenant(tenantId, userId), { tenantId, userId }, "probe");
if (compiled[0]?.sql.includes("notes =")) {
  throw new Error("Expected undefined property to be omitted from UPDATE SET");
}

const preview: PreviewResult<{ ok: boolean }, "g"> = { status: "previewed", value: { ok: true } };
const previewRun: PreviewRunResult<{ ok: boolean }, "g"> = {
  ...preview,
  metrics: { envelopeRoundTrips: 1, bodyRoundTrips: 0 },
};
const lag: Extract<ReadFailure, { kind: "ReplicaLag" }> = {
  kind: "ReplicaLag",
  requiredLsn: "0/1",
  replayedLsn: null,
};
const anchor: DerivedCanAnchorSpec<{ id: string }, "g"> = {
  invariantName: "items_cap",
  where: () => ({ id: itemId }),
  guard: "g",
};
const cteOpts: CompileCteOptions = { sqlParser: undefined };
const parsed: PgQueryParseResult = { stmts: [] };
const s = outputShape({
  id: codecs.uuid,
  note: notesCodec,
  extra: nullableField(shape.object({ n: codecs.integer })),
});

const bootstrap = emitBootstrapSql({ passwords: undefined });
if (!bootstrap.includes("app.enter_guest")) {
  throw new Error("Expected bootstrap SQL");
}

void [
  asPgClient,
  createPgDriver,
  outboxQ,
  customQ,
  planned,
  checkZeroCastDrizzle,
  claimQueueBatch,
  completeQueueItem,
  diffCatalogSnapshots,
  verifyAgainstReference,
  runVerifyCli,
  previewRun,
  lag,
  anchor,
  cteOpts,
  parsed,
  s,
  classifyInsufficientPrivilege,
  toPrivilegeMisconfigError,
  enterScopeOnConn,
  verifyRuntimeContract,
  findPgBouncerBinary,
  startPgBouncer,
];
`,
        "utf8",
      );

      try {
        await execFile(TSC_BIN, ["-p", join(dir, "tsconfig.json"), "--noEmit"], { cwd: dir });
      } catch (err) {
        const e = err as {
          readonly stdout?: string;
          readonly stderr?: string;
          readonly message: string;
        };
        throw new Error(`consumer tsc failed:\n${e.stdout ?? ""}\n${e.stderr ?? ""}\n${e.message}`);
      }

      // Prove built ESM runtime exports + shared WeakSet brand + undefined-omit behavior directly under Node.
      const runtimeCheck = await execFile(
        process.execPath,
        [
          "--input-type=module",
          "-e",
          [
            `import assert from "node:assert/strict";`,
            `const core = await import("@pgcanon/core");`,
            `const tx = await import("@pgcanon/tx");`,
            `const verify = await import("@pgcanon/verify");`,
            `const pgtest = await import("@pgcanon/pgtest");`,
            `const kernel = await import("@pgcanon/kernel");`,
            `assert.equal(typeof tx.withScope, "function");`,
            `assert.equal(typeof tx.acquireLocks, "function");`,
            `assert.equal(typeof tx.defineQueue, "function");`,
            `assert.equal(typeof verify.verifyAgainstReference, "function");`,
            `assert.equal(typeof verify.defineOverlay, "function");`,
            `assert.equal(typeof verify.emitBootstrapSql, "function");`,
            `assert.equal(typeof pgtest.startPgBouncer, "function");`,
            `const tenantId = "01960000-0000-7000-8000-000000000010";`,
            `const userId = "01960000-0000-7000-8000-000000000001";`,
            `assert.equal(tx.isValidScope(core.asTenant(tenantId, userId)), true);`,
            `assert.equal(kernel.isValidScope(tx.asTenant(tenantId, userId)), true);`,
            `const g = kernel.defineGraph({`,
            `  items: kernel.defineTable("items", {`,
            `    scope: { kind: "tenant" },`,
            `    lifecycle: { kind: "mutable" },`,
            `    columns: { tenant_id: kernel.col.uuid(), id: kernel.col.uuid().default(), title: kernel.col.text(), notes: kernel.col.text().nullable() },`,
            `    primaryKey: ["tenant_id", "id"],`,
            `    grants: { app_web: { select: true, insert: true, update: ["title", "notes"] } },`,
            `  }),`,
            `});`,
            `const fx = kernel.createEffectBuilders(g);`,
            `const itemId = "01960000-0000-7000-8000-000000000020";`,
            `const [q] = kernel.compileEffect(`,
            `  g,`,
            `  fx.update("items", { title: "Updated", notes: undefined }, { id: itemId }),`,
            `  tx.asTenant(tenantId, userId),`,
            `  { tenantId, userId },`,
            `  "probe",`,
            `);`,
            `assert.ok(!q.sql.includes("notes ="), "undefined column must be omitted at runtime");`,
            `console.log("CONSUMER_ESM_OK");`,
          ].join("\n"),
        ],
        { cwd: dir },
      );
      expect(runtimeCheck.stdout).toContain("CONSUMER_ESM_OK");
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("packs clean publish-grade tarballs for @pgcanon/{core,tx,verify,pgtest} and ships executable +x CLI bins", async () => {
    // 1. Both CLI bins must be executable (+x) and respond cleanly with zero bin-name collision.
    const verifyBin = resolve(PACKAGES_DIR, "verify/dist/bin.js");
    const kernelBin = resolve(PACKAGES_DIR, "kernel/dist/bin.js");
    await access(verifyBin, fsConstants.X_OK);
    await access(kernelBin, fsConstants.X_OK);

    const verifyHelp = await execFile(verifyBin, ["--help"]);
    expect(verifyHelp.stdout).toContain("pgcanon — PostgreSQL 15+ verification & bootstrap CLI");
    expect(verifyHelp.stdout).toContain("diff");
    expect(verifyHelp.stdout).toContain("bootstrap");

    let legacyExitCode = 0;
    let legacyStderr = "";
    try {
      await execFile(verifyBin, ["verify"]);
    } catch (err) {
      const e = err as { readonly code?: number; readonly stderr?: string };
      legacyExitCode = e.code ?? 0;
      legacyStderr = e.stderr ?? "";
    }
    expect(legacyExitCode).toBe(2);
    expect(legacyStderr).toContain("Unknown command: verify");
    expect(legacyStderr).not.toContain("pgcanon-kernel");

    const kernelHelp = await execFile(kernelBin, ["--help"]);
    expect(kernelHelp.stdout).toContain("scaffold");
    expect(kernelHelp.stdout).toContain("verify");
    expect(kernelHelp.stdout).toContain("guards");

    // 2. Pack all 4 publishable packages via `pnpm pack`, inspect every tarball's exact file list
    //    AND transformed package.json, then extract them (zero workspace symlinks!) into an isolated
    //    consumer directory and verify strict TypeScript (`skipLibCheck: false` + `exactOptionalPropertyTypes: false`),
    //    README snippets, ESM execution, and installed CLI execution.
    const packDir = await mkdtemp(join(tmpdir(), "pgcanon-pack-"));
    const unpackedConsumerDir = await mkdtemp(join(tmpdir(), "pgcanon-unpacked-consumer-"));
    try {
      const scopeDir = join(unpackedConsumerDir, "node_modules/@pgcanon");
      await mkdir(scopeDir, { recursive: true });

      const packedTgzByPkg = new Map<string, string>();
      for (const pkg of ["core", "tx", "verify", "pgtest"] as const) {
        const pkgDir = resolve(PACKAGES_DIR, pkg);
        const { stdout: packOut } = await execFile(
          "pnpm",
          ["pack", "--pack-destination", packDir],
          { cwd: pkgDir },
        );
        const tgzPath = packOut
          .trim()
          .split("\n")
          .map((l) => l.trim())
          .find((l) => l.endsWith(".tgz"));
        expect(tgzPath, `pnpm pack for @pgcanon/${pkg} must produce a .tgz`).toBeTruthy();
        packedTgzByPkg.set(`@pgcanon/${pkg}`, `file:${tgzPath as string}`);

        const { stdout: tarList } = await execFile("tar", ["-tzf", tgzPath as string]);
        const entries = tarList
          .trim()
          .split("\n")
          .filter((e) => e.length > 0);

        expect(entries).toContain("package/package.json");
        expect(entries).toContain("package/README.md");
        expect(entries).toContain("package/LICENSE");
        expect(entries).toContain("package/dist/index.js");
        expect(entries).toContain("package/dist/index.d.ts");

        // Never ship src/, test/, dangling .map files, or frozen Projection/Graph/AST files!
        for (const entry of entries) {
          expect(entry.startsWith("package/src/"), `${pkg} tarball must not include src/`).toBe(
            false,
          );
          expect(entry.startsWith("package/test/"), `${pkg} tarball must not include test/`).toBe(
            false,
          );
          expect(
            entry.endsWith(".map"),
            `${pkg} tarball must not include dangling source map "${entry}"`,
          ).toBe(false);
          expect(
            /projection|expr\.js|ast\.js|verify-schema|emit-guards|format-sql|sql-fragment-check/.test(
              entry,
            ),
            `${pkg} tarball must not include frozen/kernel file "${entry}"`,
          ).toBe(false);
        }

        // Assert exact 1-to-1 correspondence between packed dist/ files and current src/*.ts
        // modules so stale/obsolete compiled artifacts from deleted or renamed files can never
        // leak into a published tarball (Astra R26 L3).
        const collectSourceModules = async (dir: string, prefix = ""): Promise<string[]> => {
          const { readdir } = await import("node:fs/promises");
          const dirEntries = await readdir(dir, { withFileTypes: true });
          const out: string[] = [];
          for (const de of dirEntries) {
            const rel = prefix === "" ? de.name : `${prefix}/${de.name}`;
            if (de.isDirectory()) {
              out.push(...(await collectSourceModules(join(dir, de.name), rel)));
            } else if (de.isFile() && de.name.endsWith(".ts") && !de.name.endsWith(".d.ts")) {
              out.push(rel.slice(0, -3));
            }
          }
          return out;
        };
        const currentSrcModules = (
          await collectSourceModules(resolve(REPO_ROOT, "packages", pkg, "src"))
        ).filter((mod) => !((pkg === "tx" || pkg === "verify") && mod === "internal"));
        const expectedEntries = new Set<string>([
          "package/package.json",
          "package/README.md",
          "package/LICENSE",
          ...currentSrcModules.flatMap((mod) => [
            `package/dist/${mod}.js`,
            `package/dist/${mod}.d.ts`,
          ]),
        ]);
        expect(
          [...entries].sort(),
          `@pgcanon/${pkg} tarball must contain exact current src-derived dist/ entries with zero stale files`,
        ).toEqual([...expectedEntries].sort());

        if (pkg === "tx" || pkg === "verify") {
          expect(entries).not.toContain("package/dist/internal.js");
          expect(entries).not.toContain("package/dist/internal.d.ts");
        }

        if (pkg === "verify") {
          expect(entries).toContain("package/dist/bin.js");
          expect(entries).toContain("package/dist/cli.js");
        }

        // Extract tarball into isolated consumer node_modules/@pgcanon/<pkg> (NO symlinks to packages/*).
        const dest = join(scopeDir, pkg);
        await mkdir(dest, { recursive: true });
        await execFile("tar", ["-xzf", tgzPath as string, "--strip-components=1", "-C", dest]);

        // Validate transformed package.json inside the packed tarball!
        const packedManifest = JSON.parse(await readFile(join(dest, "package.json"), "utf8")) as {
          readonly name: string;
          readonly version: string;
          readonly private?: boolean;
          readonly license?: string;
          readonly engines?: { readonly node?: string };
          readonly exports?: Record<string, unknown>;
          readonly dependencies?: Record<string, string>;
        };
        const sourceManifest = JSON.parse(
          await readFile(resolve(REPO_ROOT, "packages", pkg, "package.json"), "utf8"),
        ) as { readonly version: string };
        expect(packedManifest.version).toBe(sourceManifest.version);
        expect(packedManifest.private).not.toBe(true);
        expect(packedManifest.license).toBe("MIT");
        expect(packedManifest.engines?.node).toBe(">=22.12.0");
        expect(packedManifest.exports?.["./package.json"]).toBe("./package.json");
        if (pkg === "tx" || pkg === "verify") {
          expect(packedManifest.exports?.["./internal"]).toBeUndefined();
        }
        expect(JSON.stringify(packedManifest.exports)).not.toContain("pgcanon-source");
        for (const [depName, depRange] of Object.entries(packedManifest.dependencies ?? {})) {
          expect(
            depRange.startsWith("workspace:"),
            `${pkg} packed manifest must not retain workspace: protocol for ${depName} (${depRange})`,
          ).toBe(false);
          if (depName === "@pgcanon/core") {
            expect(depRange).toBe(`^${packedManifest.version}`);
          }
        }

        // Assert zero dangling //# sourceMappingURL= references in any shipped dist/*.js or dist/*.d.ts file.
        for (const entry of entries) {
          if (entry.endsWith(".js") || entry.endsWith(".d.ts")) {
            const rel = entry.replace(/^package\//, "");
            const content = await readFile(join(dest, rel), "utf8");
            expect(
              content.includes("sourceMappingURL="),
              `${pkg}/${rel} must not contain dangling sourceMappingURL comment`,
            ).toBe(false);
          }
        }
      }

      // Wire only external third-party deps (pg, @types/pg, @types/node, drizzle-orm) into isolated consumer.
      await symlink(
        resolve(REPO_ROOT, "packages/core/node_modules/pg"),
        join(unpackedConsumerDir, "node_modules/pg"),
        "dir",
      );
      await symlink(
        resolve(REPO_ROOT, "node_modules/@types"),
        join(unpackedConsumerDir, "node_modules/@types"),
        "dir",
      );
      await symlink(
        resolve(REPO_ROOT, "examples/drizzle-starter/node_modules/drizzle-orm"),
        join(unpackedConsumerDir, "node_modules/drizzle-orm"),
        "dir",
      );

      await writeFile(
        join(unpackedConsumerDir, "package.json"),
        JSON.stringify({ name: "unpacked-consumer", private: true, type: "module" }),
        "utf8",
      );
      await writeFile(
        join(unpackedConsumerDir, "tsconfig.json"),
        JSON.stringify(
          {
            compilerOptions: {
              target: "ES2024",
              lib: ["ES2024"],
              module: "NodeNext",
              moduleResolution: "NodeNext",
              strict: true,
              noUncheckedIndexedAccess: true,
              noPropertyAccessFromIndexSignature: true,
              exactOptionalPropertyTypes: false,
              verbatimModuleSyntax: true,
              skipLibCheck: false,
              outDir: "dist",
            },
            include: ["app.ts"],
          },
          null,
          2,
        ),
        "utf8",
      );
      // Exercises all 4 unpacked tarballs + README quickstart shapes + Wave 1 DX APIs with skipLibCheck: false!
      await writeFile(
        join(unpackedConsumerDir, "app.ts"),
        `import type pg from "pg";
import {
  acquireLocks,
  asSystem,
  asTenant,
  asWorker,
  claimQueueBatch,
  codecs,
  completeQueueItem,
  createTxRunner,
  defineOverlay,
  defineQueue,
  fromPgPool,
  nullableField,
  queueFromOverlay,
  withScope,
} from "@pgcanon/tx";
import {
  emitOverlayPolicyStubs,
  emitTenantEntrySql,
  verifyAgainstReference,
} from "@pgcanon/verify";
import {
  cloneTemplateDatabase,
  createPgDriver,
  ensurePgCluster,
  getBackendPid,
  inspectActiveLocks,
  prepareTemplateDatabase,
  waitUntilBlockedBy,
  withClonedDatabase,
  withPgCluster,
  withTemplateDatabase,
  withTwoConnections,
} from "@pgcanon/pgtest";

const overlay = defineOverlay({
  tables: {
    wallets: { scope: { kind: "tenant" }, lifecycle: { kind: "mutable" } },
    wallet_events: { scope: { kind: "tenant" }, lifecycle: { kind: "appendOnly" } },
    webhook_outbox: { scope: { kind: "sink" }, lifecycle: { kind: "queue", mode: "standard" } },
  },
  lockOrder: [["wallets", "wallet_events"]],
  receipts: { table: "public.command_receipts" },
});

const q1 = defineQueue({
  table: "webhook_outbox",
  primaryKey: ["tenant_id", "id"],
  columns: {
    tenant_id: codecs.uuid,
    id: codecs.uuid,
    attempts: codecs.integer,
    delivered_at: nullableField(codecs.timestamptz),
  },
});
const q2 = queueFromOverlay(overlay, "webhook_outbox", {
  primaryKey: ["tenant_id", "id"],
  columns: {
    tenant_id: codecs.uuid,
    id: codecs.uuid,
    attempts: codecs.integer,
    delivered_at: nullableField(codecs.timestamptz),
  },
});

async function runExample(pool: pg.Pool, tenantId: string, userId: string, fromId: string, toId: string) {
  const driver = fromPgPool(pool);
  const runner = createTxRunner(driver, { overlay, applicationName: true });
  const res = await runner.withScope(
    asTenant(tenantId, userId),
    { operation: "unpacked.transfer", guards: ["NotAllowed", "InsufficientFunds"] as const },
    async (tx) => {
      const _scopedTenant: string = tx.runtime.tenantId;
      void _scopedTenant;
      if (fromId === toId) {
        return tx.reject("NotAllowed");
      }
      // @ts-expect-error — misspelled guard must fail compile-time check!
      if (fromId === "bad") return tx.reject("MisspelledGuard");
      const [walletLock] = await tx.acquireLocks([
        {
          kind: "rows",
          table: "wallets",
          keys: [{ id: fromId }, { id: toId }],
          keyCodecs: { id: codecs.uuid },
          returning: { id: codecs.uuid, balance: codecs.bigint, memo: nullableField(codecs.text) },
        },
      ]);
      const _bal: bigint | undefined = walletLock.rows[0]?.balance;
      const _memo: string | null | undefined = walletLock.rows[0]?.memo;
      void [_bal, _memo];
      // Astra H4: excess keyCodecs omitted from keys must NOT infer absent fields as required numbers!
      const [excessLock] = await tx.acquireLocks([
        {
          kind: "rows",
          table: "wallets",
          keys: [{ id: fromId }],
          keyCodecs: { id: codecs.uuid, n: codecs.integer },
        },
      ]);
      const _lockedId: string | undefined = excessLock.rows[0]?.id;
      void _lockedId;
      if (excessLock.rows[0] !== undefined) {
        // @ts-expect-error — n was not in keys so it must NOT be inferred as number!
        const _badExcess: number = excessLock.rows[0].n;
        void _badExcess;
      }
      // Opus B3 (Wave 2): misspelled table name in tx.acquireLocks fails compile-time check!
      if (fromId === "bad-table") {
        await tx.acquireLocks([
          {
            kind: "rows",
            // @ts-expect-error — typo table name must fail compile-time check against overlay!
            table: "wallts",
            keys: [{ id: fromId }],
            keyCodecs: { id: codecs.uuid },
          },
        ]);
      }
      // Astra M-03: conditional returning ({ label } | undefined) distributes across union instead of collapsing to key-only!
      const wantLabel = fromId.length > 0;
      const [unionReturningLock] = await tx.acquireLocks([
        {
          kind: "rows",
          table: "wallets",
          keys: [{ id: fromId }],
          keyCodecs: { id: codecs.uuid },
          returning: wantLabel ? { label: codecs.text } : undefined,
        },
      ]);
      const _unionRow = unionReturningLock.rows[0];
      if (_unionRow !== undefined) {
        // @ts-expect-error — id is NOT guaranteed when returning may be { label }!
        const _badUnnarrowedId: string = _unionRow.id;
        // @ts-expect-error — label is NOT guaranteed when returning may be undefined!
        const _badUnnarrowedLabel: string = _unionRow.label;
        void [_badUnnarrowedId, _badUnnarrowedLabel];
        if (!("id" in _unionRow)) {
          const _lbl: string = _unionRow.label;
          void _lbl;
        }
      }
      // Astra M9: optional lock-key properties must stay optional in default row inference!
      const optKeys: { readonly id: string; readonly shard?: number }[] = [{ id: fromId }];
      const [optKeyLock] = await tx.acquireLocks([
        {
          kind: "rows",
          table: "wallets",
          keys: optKeys,
          keyCodecs: { id: codecs.uuid, shard: codecs.integer },
        },
      ]);
      const _optRow = optKeyLock.rows[0];
      if (_optRow !== undefined) {
        const _reqId: string = _optRow.id;
        const _optShard: number | undefined = _optRow.shard;
        void [_reqId, _optShard];
        // @ts-expect-error — shard was optional in keys and may not be selected!
        const _badRequiredShard: number = _optRow.shard;
        void _badRequiredShard;
      }
      const client: pg.PoolClient = tx.pgClient;
      const pids = (direct: pg.Client): Promise<number>[] =>
        [client, direct, tx.conn].map((conn) => getBackendPid(conn));
      void pids;
      const rows = await client.query<{ id: string }>("SELECT id FROM wallets");
      return rows.rows.length;
    },
  );
  if (res.status === "commit_unknown") {
    throw res.error;
  }
  const workerScope = asWorker("outbox-worker");
  const sysScope = asSystem("audit-job", tenantId, "reconcile");
  void sysScope;
  const batch = await runner.claimQueueBatch(q1, {
    scope: workerScope,
    limit: 10,
    leaseSeconds: 30,
    selectColumns: ["tenant_id", "id", "attempts", "delivered_at"],
  });
  // Astra H4: dynamic non-tuple selectColumns array MUST infer Partial row (not required attempts)!
  const dynamicCols: ("id" | "attempts")[] = ["id"];
  const dynBatch = await runner.claimQueueBatch(q1, {
    scope: workerScope,
    limit: 5,
    leaseSeconds: 30,
    selectColumns: dynamicCols,
  });
  if (dynBatch.items[0] !== undefined) {
    // @ts-expect-error — dynamic array selectColumns yields Partial row; attempts may be undefined!
    const _badDyn: number = dynBatch.items[0].row.attempts;
    void _badDyn;
  }
  // Astra M-08: union-valued fixed-length tuple [unionKey] as const MUST infer Partial (not required attempts)!
  const runtimeKey = ("id" as "id" | "attempts");
  const unionTupleBatch = await runner.claimQueueBatch(q1, {
    scope: workerScope,
    limit: 5,
    leaseSeconds: 30,
    selectColumns: [runtimeKey] as const,
  });
  if (unionTupleBatch.items[0] !== undefined) {
    // @ts-expect-error — union-valued tuple position yields Partial row; attempts may be undefined!
    const _badUnionTuple: number = unionTupleBatch.items[0].row.attempts;
    void _badUnionTuple;
  }
  for (const { row, claim } of batch.items) {
    const _delivered: string | null = row.delivered_at;
    void _delivered;
    const completed = await runner.completeQueueItem(q2, {
      scope: workerScope,
      claim,
      outcome: "delivered",
    });
    if (completed.updated) {
      const _after: string = completed.statusAfter;
      void _after;
    } else {
      // @ts-expect-error — statusAfter does not exist when updated === false!
      const _badAfter: string = completed.statusAfter;
      void _badAfter;
    }
    // Opus C1 (Wave 2) + Opus A2 (Wave 3): atomic in-tx queue completion compiles cleanly and narrows updated: true by default!
    const atomicRes = await runner.withScope(workerScope, { operation: "unpacked.atomic_complete" }, async (tx) => {
      const done = await completeQueueItem(tx, q2, { claim, outcome: "delivered" });
      const _guaranteedTrue: true = done.updated;
      const _guaranteedStatus: string = done.statusAfter;
      const optReturn = await completeQueueItem(tx, q2, { claim, outcome: "delivered", onStale: "return" });
      const _mayBeFalse: boolean = optReturn.updated;
      if (false) {
        // @ts-expect-error — in-tx completeQueueItem forbids standalone envelope options like scope
        await completeQueueItem(tx, q2, { scope: workerScope, claim, outcome: "delivered" });
      }
      return [_guaranteedTrue, _guaranteedStatus, _mayBeFalse] as const;
    });
    if (atomicRes.status === "rejected" && atomicRes.reason.kind === "LeaseLost") {
      const _lostQueue: string = atomicRes.reason.queue;
      void _lostQueue;
    }
    // Opus B5 + Astra B1 (Wave 3): unbound withScope requires 2nd arg for tx.acquireLocks; overlay-bound disallows schema override!
    if (false) {
      await withScope(driver, workerScope, { operation: "unpacked.unbound" }, async (tx) => {
        // @ts-expect-error — unbound withScope has no 1-arg tx.acquireLocks
        await tx.acquireLocks([{ kind: "rows", table: "wallets", keys: [{ id: tenantId }], keyCodecs: { id: codecs.uuid } }]);
      });
      await runner.withScope(workerScope, { operation: "unpacked.bound_schema" }, async (tx) => {
        await tx.acquireLocks([
          {
            kind: "rows",
            table: "wallets",
            // @ts-expect-error — overlay-bound 1-arg tx.acquireLocks forbids ad-hoc schema override
            schema: "other_schema",
            keys: [{ id: tenantId }],
            keyCodecs: { id: codecs.uuid },
          },
        ]);
      });
      // @ts-expect-error — queueFromOverlay rejects non-queue or misspelled table names at compile time
      queueFromOverlay(overlay, "not_a_queue", { columns: { id: codecs.uuid } });
      // @ts-expect-error — checkRuntimeContract rejects legacy booleans; use "auto" | "always" | "never"
      await verifyAgainstReference(driver, { kind: "driver", driver }, { checkRuntimeContract: true });
    }
    // Astra A9 (Wave 3): union-valued queue lifecycle distributes cleanly instead of collapsing to "standard"!
    const dynamicMode: "standard" | "coalescing" = Math.random() > 0.5 ? "standard" : "coalescing";
    const dynamicOverlay = defineOverlay({
      tables: {
        dyn_q: {
          scope: { kind: "sink" },
          primaryKey: ["id"],
          lifecycle:
            dynamicMode === "coalescing"
              ? { kind: "queue", mode: "coalescing", revColumn: "rev" }
              : { kind: "queue", mode: "standard" },
        },
      },
    });
    const dynQ = queueFromOverlay(dynamicOverlay, "dyn_q", {
      columns: { id: codecs.uuid, status: codecs.text, available_at: codecs.timestamptz, attempts: codecs.integer, lease_epoch: nullableField(codecs.uuid), rev: codecs.bigint },
    });
    const _dynModeCheck: "standard" | "coalescing" = dynQ.lifecycle.mode;
    void _dynModeCheck;
    // Astra B2 (Wave 3): coalescing QueueClaim requires rev: bigint (never undefined)!
    const coalQ = defineQueue({
      table: "public.coal_jobs",
      mode: "coalescing",
      revColumn: "rev",
      primaryKey: ["id"],
      columns: { id: codecs.uuid, status: codecs.text, available_at: codecs.timestamptz, lease_epoch: nullableField(codecs.uuid), rev: codecs.bigint },
    });
    if (Math.random() < -1) {
      const coalBatch = await claimQueueBatch(driver, coalQ, { scope: workerScope, limit: 1, leaseSeconds: 30 });
      const firstCoal = coalBatch.items[0];
      if (firstCoal !== undefined) {
        const _requiredRev: bigint = firstCoal.claim.rev;
        void _requiredRev;
      }
    }
    if (false) {
      // @ts-expect-error — retry outcome requires retryDelaySeconds!
      await runner.completeQueueItem(q2, {
        scope: workerScope,
        claim,
        outcome: "retry",
      });
      // @ts-expect-error — wrong primary key field must fail compile-time check!
      await runner.completeQueueItem(q2, {
        scope: workerScope,
        key: { wrong_key: row.id },
        outcome: "delivered",
        expectedAttempts: row.attempts,
      });
    }
  }
  return res;
}

const entrySql = emitTenantEntrySql({ tenantsTable: "public.tenants", membersTable: "public.tenant_members" });
const stubSql = emitOverlayPolicyStubs(overlay);
if (!entrySql.includes("enter_tenant_user") || !stubSql.includes("wallets")) {
  throw new Error("Unexpected SQL output from unpacked @pgcanon/verify");
}
void [
  runExample,
  entrySql,
  stubSql,
  withScope,
  acquireLocks,
  claimQueueBatch,
  completeQueueItem,
  verifyAgainstReference,
  ensurePgCluster,
  prepareTemplateDatabase,
  cloneTemplateDatabase,
  createPgDriver,
  getBackendPid,
  inspectActiveLocks,
  waitUntilBlockedBy,
  withPgCluster,
  withTemplateDatabase,
  withClonedDatabase,
  withTwoConnections,
];
console.log("UNPACKED_APP_RUNTIME_OK");
`,
        "utf8",
      );

      // Separate Drizzle interop check (skipLibCheck: true only because third-party drizzle-orm@0.45.x
      // ships optional gel/mysql2 d.ts files that require skipLibCheck).
      await writeFile(
        join(unpackedConsumerDir, "tsconfig.drizzle.json"),
        JSON.stringify(
          {
            compilerOptions: {
              target: "ES2024",
              lib: ["ES2024"],
              module: "NodeNext",
              moduleResolution: "NodeNext",
              strict: true,
              noUncheckedIndexedAccess: true,
              noPropertyAccessFromIndexSignature: true,
              exactOptionalPropertyTypes: false,
              verbatimModuleSyntax: true,
              skipLibCheck: true,
              noEmit: true,
            },
            include: ["drizzle-interop.ts"],
          },
          null,
          2,
        ),
        "utf8",
      );
      await writeFile(
        join(unpackedConsumerDir, "drizzle-interop.ts"),
        `import type pg from "pg";
import { drizzle } from "drizzle-orm/node-postgres";
import { pgTable, text, uuid } from "drizzle-orm/pg-core";
import { asTenant, fromPgPool, withScope } from "@pgcanon/tx";

const wallets = pgTable("wallets", {
  tenantId: uuid("tenant_id").notNull(),
  id: uuid("id").notNull(),
  code: text("code").notNull(),
});
const schema = { wallets };

async function runDrizzle(pool: pg.Pool, tenantId: string, userId: string) {
  const driver = fromPgPool(pool);
  return withScope(driver, asTenant(tenantId, userId), { operation: "unpacked.drizzle" }, async (tx) => {
    const db = drizzle(tx.pgClient, { schema });
    return db.select().from(wallets);
  });
}
void runDrizzle;
`,
        "utf8",
      );

      try {
        await execFile(TSC_BIN, ["-p", join(unpackedConsumerDir, "tsconfig.json")], {
          cwd: unpackedConsumerDir,
        });
      } catch (err) {
        const e = err as {
          readonly stdout?: string;
          readonly stderr?: string;
          readonly message: string;
        };
        throw new Error(
          `unpacked tarball consumer tsc (skipLibCheck: false) failed:\n${e.stdout ?? ""}\n${e.stderr ?? ""}\n${e.message}`,
        );
      }

      // Execute the compiled consumer app.js to prove top-level overlay/queue/SQL declarations run cleanly!
      const appRun = await execFile(process.execPath, [join(unpackedConsumerDir, "dist/app.js")], {
        cwd: unpackedConsumerDir,
      });
      expect(appRun.stdout).toContain("UNPACKED_APP_RUNTIME_OK");

      try {
        await execFile(
          TSC_BIN,
          ["-p", join(unpackedConsumerDir, "tsconfig.drizzle.json"), "--noEmit"],
          { cwd: unpackedConsumerDir },
        );
      } catch (err) {
        const e = err as {
          readonly stdout?: string;
          readonly stderr?: string;
          readonly message: string;
        };
        throw new Error(
          `unpacked tarball Drizzle interop tsc failed:\n${e.stdout ?? ""}\n${e.stderr ?? ""}\n${e.message}`,
        );
      }

      // Execute unpacked ESM packages + unpacked CLI bin directly under Node.
      const verifyPkgJson = JSON.parse(
        await readFile(resolve(REPO_ROOT, "packages/verify/package.json"), "utf8"),
      ) as { readonly version: string };
      const unpackedBin = join(scopeDir, "verify/dist/bin.js");
      await access(unpackedBin, fsConstants.X_OK);
      const binOut = await execFile(unpackedBin, ["--help"]);
      expect(binOut.stdout).toContain("pgcanon — PostgreSQL 15+ verification & bootstrap CLI");
      expect(binOut.stdout).not.toContain("@pgcanon/kernel");
      const versionOut = await execFile(unpackedBin, ["--version"]);
      expect(versionOut.stdout.trim()).toBe(`@pgcanon/verify ${verifyPkgJson.version}`);
      const stubsHelpOut = await execFile(unpackedBin, ["stubs", "--help"]);
      expect(stubsHelpOut.stdout).toContain("Usage: pgcanon stubs --overlay <path>");

      // Independent clean package-manager install from local .tgz tarballs (zero manual node_modules symlinks):
      // verifies real pnpm dependency deduplication, single @pgcanon/core WeakSet identity, and CLI execution.
      const pmInstallDir = await mkdtemp(join(tmpdir(), "pgcanon-pnpm-tarball-install-"));
      try {
        const tgzByPkg = Object.fromEntries(packedTgzByPkg.entries());
        const pgVer = (
          JSON.parse(
            await readFile(
              resolve(REPO_ROOT, "packages/core/node_modules/pg/package.json"),
              "utf8",
            ),
          ) as { readonly version: string }
        ).version;
        await writeFile(
          join(pmInstallDir, "package.json"),
          JSON.stringify(
            {
              name: "clean-tarball-consumer",
              private: true,
              type: "module",
              dependencies: {
                ...tgzByPkg,
                pg: pgVer,
              },
            },
            null,
            2,
          ),
          "utf8",
        );
        await writeFile(
          join(pmInstallDir, "pnpm-workspace.yaml"),
          `overrides:\n  "@pgcanon/core": ${JSON.stringify(tgzByPkg["@pgcanon/core"])}\n`,
          "utf8",
        );
        try {
          await execFile(
            "pnpm",
            ["install", "--offline", "--ignore-scripts", "--no-lockfile", "--prefer-offline"],
            { cwd: pmInstallDir },
          );
        } catch (err) {
          const text =
            String((err as { stderr?: string; stdout?: string; message?: string })?.stderr ?? "") +
            String((err as { stdout?: string })?.stdout ?? "") +
            String((err as { message?: string })?.message ?? "");
          if (!text.includes("ERR_PNPM_NO_OFFLINE_META")) throw err;
          await execFile(
            "pnpm",
            ["install", "--prefer-offline", "--ignore-scripts", "--no-lockfile"],
            { cwd: pmInstallDir },
          );
        }
        const pmRun = await execFile(
          process.execPath,
          [
            "--input-type=module",
            "-e",
            [
              `import assert from "node:assert/strict";`,
              `import { createRequire } from "node:module";`,
              `const core = await import("@pgcanon/core");`,
              `const tx = await import("@pgcanon/tx");`,
              `const verify = await import("@pgcanon/verify");`,
              `const verifyCli = await import("@pgcanon/verify/cli");`,
              `const pgtest = await import("@pgcanon/pgtest");`,
              `const req = createRequire(import.meta.url);`,
              `assert.equal(req("@pgcanon/core/package.json").version, ${JSON.stringify(verifyPkgJson.version)});`,
              `const s = core.asTenant("01960000-0000-7000-8000-000000000010", "01960000-0000-7000-8000-000000000001");`,
              `assert.equal(tx.isValidScope(s), true);`,
              `assert.equal(typeof verify.emitOverlayPolicyStubs, "function");`,
              `assert.equal(typeof verifyCli.runCli, "function");`,
              `assert.deepEqual(Object.keys(verifyCli).sort(), ["runCli"]);`,
              `assert.equal(typeof pgtest.prepareTemplateDatabase, "function");`,
              `console.log("PNPM_TARBALL_INSTALL_OK");`,
            ].join("\n"),
          ],
          { cwd: pmInstallDir },
        );
        expect(pmRun.stdout).toContain("PNPM_TARBALL_INSTALL_OK");
        const pmBinOut = await execFile(
          join(pmInstallDir, "node_modules/.bin/pgcanon"),
          ["--version"],
          { cwd: pmInstallDir },
        );
        expect(pmBinOut.stdout.trim()).toBe(`@pgcanon/verify ${verifyPkgJson.version}`);
      } finally {
        await rm(pmInstallDir, { recursive: true, force: true });
      }

      const esmOut = await execFile(
        process.execPath,
        [
          "--input-type=module",
          "-e",
          [
            `import assert from "node:assert/strict";`,
            `const core = await import("@pgcanon/core");`,
            `const tx = await import("@pgcanon/tx");`,
            `const verify = await import("@pgcanon/verify");`,
            `const verifyCli = await import("@pgcanon/verify/cli");`,
            `const pgtest = await import("@pgcanon/pgtest");`,
            `assert.equal(typeof core.fromPgPool, "function");`,
            `assert.equal(typeof tx.fromPgPool, "function");`,
            `assert.equal(typeof pgtest.createPgDriver, "function");`,
            `assert.equal(typeof verify.emitTenantEntrySql, "function");`,
            `assert.equal(typeof verifyCli.runCli, "function");`,
            `const s = core.asTenant("01960000-0000-7000-8000-000000000010", "01960000-0000-7000-8000-000000000001");`,
            `assert.equal(tx.isValidScope(s), true);`,
            `console.log("UNPACKED_TARBALL_ESM_OK");`,
          ].join("\n"),
        ],
        { cwd: unpackedConsumerDir },
      );
      expect(esmOut.stdout).toContain("UNPACKED_TARBALL_ESM_OK");
    } finally {
      await rm(packDir, { recursive: true, force: true });
      await rm(unpackedConsumerDir, { recursive: true, force: true });
    }
  });
});
