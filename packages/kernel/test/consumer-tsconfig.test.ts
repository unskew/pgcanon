/**
 * Core invariant: Verifies `@pgcanon/kernel` built `dist/` package `exports`
 * (`.`, `./testing`) under a real external consumer TypeScript config with
 * `strict: true`, `noUncheckedIndexedAccess: true`, and
 * `exactOptionalPropertyTypes: false`, plus runtime `undefined`-omit soundness.
 */

import { execFile as execFileCallback } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { beforeAll, describe, expect, it } from "vitest";

const execFile = promisify(execFileCallback);

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(THIS_DIR, "../../..");
const KERNEL_DIR = resolve(REPO_ROOT, "packages/kernel");
const TSC_BIN = resolve(REPO_ROOT, "node_modules/.bin/tsc");

describe("Built dist/ exports & consumer exactOptionalPropertyTypes: false soundness", () => {
  beforeAll(async () => {
    if (
      !existsSync(resolve(KERNEL_DIR, "dist/index.d.ts")) ||
      !existsSync(resolve(KERNEL_DIR, "dist/index.js")) ||
      !existsSync(resolve(KERNEL_DIR, "dist/testing/index.d.ts")) ||
      !existsSync(resolve(KERNEL_DIR, "dist/testing/index.js"))
    ) {
      await execFile(TSC_BIN, ["-b", KERNEL_DIR], { cwd: REPO_ROOT });
    }
  });

  it("typechecks and executes an external consumer against dist/ with exactOptionalPropertyTypes: false", async () => {
    const dir = await mkdtemp(join(tmpdir(), "pgcanon-consumer-"));
    try {
      const scopeDir = join(dir, "node_modules/@pgcanon");
      await mkdir(scopeDir, { recursive: true });
      await symlink(KERNEL_DIR, join(scopeDir, "kernel"), "dir");
      await symlink(resolve(REPO_ROOT, "node_modules/pg"), join(dir, "node_modules/pg"), "dir");
      await symlink(
        resolve(REPO_ROOT, "node_modules/@types"),
        join(dir, "node_modules/@types"),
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
  asTenant,
  classifyInsufficientPrivilege,
  codecs,
  col,
  type CompileCteOptions,
  compileEffect,
  createEffectBuilders,
  defineCodec,
  defineGraph,
  defineTable,
  type DerivedCanAnchorSpec,
  emitKernelBootstrapSql,
  enterScopeOnConn,
  nullableField,
  outputShape,
  type PgQueryParseResult,
  type PreviewResult,
  type PreviewRunResult,
  type ReadFailure,
  shape,
  toPrivilegeMisconfigError,
  verifyKernelRuntimeContract,
} from "@pgcanon/kernel";
import { findPgBouncerBinary, startPgBouncer } from "@pgcanon/kernel/testing";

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

const bootstrap = emitKernelBootstrapSql({ passwords: undefined });
if (!bootstrap.includes("app.enter_guest")) {
  throw new Error("Expected bootstrap SQL");
}

void [
  previewRun,
  lag,
  anchor,
  cteOpts,
  parsed,
  s,
  classifyInsufficientPrivilege,
  toPrivilegeMisconfigError,
  enterScopeOnConn,
  verifyKernelRuntimeContract,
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

      // Prove built ESM runtime exports + undefined-omit behavior directly under Node.
      const runtimeCheck = await execFile(
        process.execPath,
        [
          "--input-type=module",
          "-e",
          [
            `import assert from "node:assert/strict";`,
            `const m = await import("@pgcanon/kernel");`,
            `const t = await import("@pgcanon/kernel/testing");`,
            `assert.equal(typeof m.emitKernelBootstrapSql, "function");`,
            `assert.equal(typeof m.verifyKernelRuntimeContract, "function");`,
            `assert.equal(typeof m.createEffectBuilders, "function");`,
            `assert.equal(typeof m.classifyInsufficientPrivilege, "function");`,
            `assert.equal(typeof m.toPrivilegeMisconfigError, "function");`,
            `assert.equal(typeof m.enterScopeOnConn, "function");`,
            `assert.equal(typeof m.defineCodec, "function");`,
            `assert.equal(typeof t.startPgBouncer, "function");`,
            `const g = m.defineGraph({`,
            `  items: m.defineTable("items", {`,
            `    scope: { kind: "tenant" },`,
            `    lifecycle: { kind: "mutable" },`,
            `    columns: { tenant_id: m.col.uuid(), id: m.col.uuid().default(), title: m.col.text(), notes: m.col.text().nullable() },`,
            `    primaryKey: ["tenant_id", "id"],`,
            `    grants: { app_web: { select: true, insert: true, update: ["title", "notes"] } },`,
            `  }),`,
            `});`,
            `const fx = m.createEffectBuilders(g);`,
            `const tenantId = "01960000-0000-7000-8000-000000000010";`,
            `const userId = "01960000-0000-7000-8000-000000000001";`,
            `const itemId = "01960000-0000-7000-8000-000000000020";`,
            `const [q] = m.compileEffect(`,
            `  g,`,
            `  fx.update("items", { title: "Updated", notes: undefined }, { id: itemId }),`,
            `  m.asTenant(tenantId, userId),`,
            `  { tenantId, userId },`,
            `  "consumer_probe",`,
            `);`,
            `assert.ok(q !== undefined);`,
            `assert.equal(q.sql.includes("notes ="), false);`,
            `assert.equal(q.sql.includes("title = $"), true);`,
            `assert.deepEqual(q.params, ["Updated", tenantId, itemId]);`,
            `assert.throws(() => m.compileEffect(g, fx.update("items", { title: "X" }, { id: itemId, title: undefined }), m.asTenant(tenantId, userId), { tenantId, userId }, "consumer_bad_where"), (e) => e.code === "PGCANON_UNDEFINED_PARAM");`,
          ].join("\n"),
        ],
        { cwd: dir },
      );
      expect(runtimeCheck.stderr).toBe("");
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
