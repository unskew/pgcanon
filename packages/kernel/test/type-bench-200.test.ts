/**
 * Core invariant: Verifies `Graph` TypeScript instantiation performance against
 * the House Style §1 budget (`<= 250,000` instantiations and `<= 2.5s` check time)
 * on a synthetic 200-table graph compiled with `tsc --noEmit --extendedDiagnostics`.
 */

import { execFile as execFileCallback } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { describe, expect, it } from "vitest";

const execFile = promisify(execFileCallback);

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(THIS_DIR, "../../..");
const TSC_BIN = resolve(REPO_ROOT, "node_modules/.bin/tsc");
const KERNEL_INDEX = resolve(REPO_ROOT, "packages/kernel/src/index.js");

function generateSynthetic200TableSource(): string {
  const lines: string[] = [
    `import { codecs, col, defineGraph, defineProjection, defineTable, lockedTransition, outputShape, type RowOf, type WriteSurfaceOf } from ${JSON.stringify(KERNEL_INDEX)};`,
    "",
    "const tables = {",
  ];

  for (let i = 1; i <= 200; i += 1) {
    const lifecycle =
      i % 5 === 0 ? `{ kind: "appendOnly" as const }` : `{ kind: "mutable" as const }`;
    const grants =
      i % 5 === 0
        ? `{ app_web: { select: true, insert: true } }`
        : `{ app_web: { select: true, insert: true, update: ["title"] } }`;
    lines.push(
      `  t_${i}: defineTable("t_${i}", {`,
      `    scope: { kind: "tenant" },`,
      `    lifecycle: ${lifecycle},`,
      `    columns: {`,
      `      tenant_id: col.uuid(),`,
      `      id: col.uuid().default(),`,
      `      title: col.text(),`,
      `      amount_minor: col.bigint(),`,
      `      notes: col.text().nullable(),`,
      `      created_at: col.timestamptz().default(),`,
      `    },`,
      `    primaryKey: ["tenant_id", "id"],`,
      `    grants: ${grants},`,
      `  }),`,
    );
  }

  lines.push(
    "} as const;",
    "",
    "export const synthetic200Graph = defineGraph(tables)",
    "  .relations({",
    '    t_1: { children: { kind: "many", fromTable: "t_1", fromColumns: ["tenant_id", "id"], toTable: "t_2", toColumns: ["tenant_id", "id"] } },',
    "  })",
    "  .invariants([",
    '    { kind: "footprint", name: "fp_1", anchor: "advisory:t_1", covers: ["t_1", "t_2"], errorCode: "busy" },',
    "  ])",
    "  .policies([",
    '    { name: "t_1_sel", table: "t_1", permissive: true, command: "SELECT", roles: ["app_web"], using: "tenant_id = app.current_tenant_id()" },',
    "  ]);",
    "",
    "export type SampleRow1 = RowOf<typeof synthetic200Graph.tables.t_1>;",
    "export type SampleRow200 = RowOf<typeof synthetic200Graph.tables.t_200>;",
    "export type SampleWrite5 = WriteSurfaceOf<typeof synthetic200Graph.tables.t_5>;",
    "export type SampleWrite1 = WriteSurfaceOf<typeof synthetic200Graph.tables.t_1>;",
    "",
    "export const benchProjection = defineProjection(synthetic200Graph, {",
    '  name: "bench.t_1_with_children",',
    '  from: "t_1",',
    '  alias: "t1",',
    '  cardinality: "many",',
    '  scopes: ["tenant"],',
    "  limit: 20,",
    "  select: ({ cols, expr, many }) => ({",
    "    id: cols.id,",
    "    title: cols.title,",
    "    amountMinor: cols.amount_minor,",
    '    children: many("children", {',
    "      table: synthetic200Graph.tables.t_2,",
    '      alias: "t2",',
    "      orderBy: ({ cols: c }) => [expr.asc(c.id)],",
    "      select: ({ cols: c }) => ({ id: c.id, title: c.title }),",
    "    }),",
    "  }),",
    "});",
    "",
    "export const benchTransition = lockedTransition<",
    "  { readonly id: string; readonly title: string },",
    "  { readonly id: string },",
    "  { readonly id: typeof codecs.uuid; readonly title: typeof codecs.text },",
    '  "emptyTitle",',
    "  never,",
    '  readonly ["tenant"]',
    ">(synthetic200Graph, {",
    '  name: "bench.rename_t1",',
    '  scopes: ["tenant"],',
    '  touchesTables: ["t_1"],',
    "  output: outputShape({ id: codecs.uuid, title: codecs.text }),",
    '  locks: ({ input }) => [{ kind: "scopeLock", table: "t_1", where: { id: input.id } }],',
    "  loadState: async ({ input }) => ({ id: input.id }),",
    "  decide: ({ state, input }) => {",
    '    if (input.title === "") return { kind: "guardFailed", guard: "emptyTitle" };',
    "    return {",
    '      kind: "apply",',
    '      effects: [{ kind: "update", table: "t_1", set: { title: input.title }, where: { id: state.id } }],',
    "      buildValue: () => ({ id: state.id, title: input.title }),",
    "    };",
    "  },",
    "});",
    "",
  );
  return lines.join("\n");
}

describe("Iteration 1 — Synthetic 200-Table tsc --extendedDiagnostics Budget", () => {
  it("stays strictly under <= 250k instantiations and <= 2.5s check time", async () => {
    const workDir = await mkdtemp(join(tmpdir(), "pgcanon-tsbench-"));
    try {
      const benchFile = join(workDir, "bench-200.ts");
      const tsconfigFile = join(workDir, "tsconfig.json");
      const pkgJsonFile = join(workDir, "package.json");

      await writeFile(pkgJsonFile, JSON.stringify({ type: "module" }), "utf8");
      await writeFile(benchFile, generateSynthetic200TableSource(), "utf8");
      await writeFile(
        tsconfigFile,
        JSON.stringify({
          extends: resolve(REPO_ROOT, "tsconfig.base.json"),
          compilerOptions: {
            noEmit: true,
            declaration: false,
            declarationMap: false,
            sourceMap: false,
            typeRoots: [resolve(REPO_ROOT, "node_modules/@types")],
          },
          files: [benchFile],
        }),
        "utf8",
      );

      let stdout = "";
      try {
        const res = await execFile(TSC_BIN, [
          "-p",
          tsconfigFile,
          "--noEmit",
          "--extendedDiagnostics",
        ]);
        stdout = res.stdout;
      } catch (err) {
        const e = err as {
          readonly stdout?: string;
          readonly stderr?: string;
          readonly message: string;
        };
        throw new Error(
          `tsc failed: ${e.message}\nSTDOUT:\n${e.stdout ?? ""}\nSTDERR:\n${e.stderr ?? ""}`,
        );
      }

      const instMatch = /Instantiations:\s+(\d+)/.exec(stdout);
      const checkMatch = /Check time:\s+([\d.]+)s/.exec(stdout);
      expect(instMatch, `Missing Instantiations in tsc output:\n${stdout}`).not.toBeNull();
      expect(checkMatch, `Missing Check time in tsc output:\n${stdout}`).not.toBeNull();

      const instantiations = Number.parseInt(instMatch?.[1] ?? "999999999", 10);
      const checkSeconds = Number.parseFloat(checkMatch?.[1] ?? "999");

      expect(instantiations).toBeLessThanOrEqual(250_000);
      expect(checkSeconds).toBeLessThanOrEqual(2.5);
    } finally {
      await rm(workDir, { recursive: true, force: true });
    }
  });
});
