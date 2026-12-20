/**
 * Core invariant: Mechanically enforces ADR-001 through ADR-005 module and
 * package boundaries across `@pgcanon/tx`, `@pgcanon/verify`, `@pgcanon/pgtest`,
 * and pure compiler/diff modules — ensuring zero runtime leakage of the frozen
 * `Projection` / `expr` AST into `@pgcanon/tx` or `@pgcanon/verify`, and zero
 * `pg` / filesystem I/O imports in pure modules.
 */

import { readFileSync } from "node:fs";
import { dirname, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const KERNEL_SRC_DIR = resolve(THIS_DIR, "../src");

/**
 * Extracts runtime ES module specifiers from a TS source file, skipping
 * `import type ...`, `export type ...`, and type-only named imports
 * (`import { type Foo, type Bar } from "..."`).
 */
function extractRuntimeImportSpecifiers(source: string): readonly string[] {
  const withoutComments = source.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/[^\n]*/g, "");
  const specifiers: string[] = [];
  const stmtRe =
    /\b(?:import|export)\s+([\s\S]*?)\s+from\s+["']([^"']+)["']|\bimport\s+["']([^"']+)["']/g;
  for (const match of withoutComments.matchAll(stmtRe)) {
    const bareSideEffect = match[3];
    if (bareSideEffect !== undefined) {
      specifiers.push(bareSideEffect);
      continue;
    }
    const clause = (match[1] ?? "").trim();
    const spec = match[2];
    if (spec === undefined) continue;
    if (/^type\b/.test(clause)) {
      continue;
    }
    if (clause.startsWith("{") && clause.endsWith("}")) {
      const members = clause
        .slice(1, -1)
        .split(",")
        .map((m) => m.trim())
        .filter((m) => m.length > 0);
      if (members.length > 0 && members.every((m) => /^type\b/.test(m))) {
        continue;
      }
    }
    specifiers.push(spec);
  }
  return specifiers;
}

function collectTransitiveRuntimeGraph(entryRelPath: string): {
  readonly localFiles: ReadonlySet<string>;
  readonly externalPackages: ReadonlySet<string>;
} {
  const localFiles = new Set<string>();
  const externalPackages = new Set<string>();
  const queue = [resolve(KERNEL_SRC_DIR, entryRelPath)];
  const visited = new Set<string>();

  while (queue.length > 0) {
    const absPath = queue.pop();
    if (absPath === undefined || visited.has(absPath)) continue;
    visited.add(absPath);
    const rel = relative(KERNEL_SRC_DIR, absPath).replaceAll("\\", "/");
    localFiles.add(rel);

    const src = readFileSync(absPath, "utf8");
    for (const spec of extractRuntimeImportSpecifiers(src)) {
      if (spec.startsWith(".")) {
        const target = resolve(dirname(absPath), spec.replace(/\.js$/, ".ts"));
        queue.push(target);
      } else {
        externalPackages.add(spec);
      }
    }
  }
  return { localFiles, externalPackages };
}

const PROJECTION_AST_MODULES = [
  "ast.ts",
  "expr.ts",
  "projection.ts",
  "projection-sources.ts",
  "projection-joins.ts",
  "projection-scope.ts",
  "projection-decode.ts",
  "compile-projection-lateral.ts",
  "compile-projection-batched.ts",
  "explain.ts",
] as const;

describe("Architecture boundaries (ADR-001 through ADR-005)", () => {
  it("@pgcanon/tx (entry-tx.ts) has zero runtime imports of Projection/expr AST or verifier modules", () => {
    const { localFiles } = collectTransitiveRuntimeGraph("entry-tx.ts");
    for (const forbidden of [
      ...PROJECTION_AST_MODULES,
      "verify-schema.ts",
      "verify-reference.ts",
      "verify-checks-integrity.ts",
      "verify-checks-security.ts",
      "catalog-diff.ts",
      "catalog-introspect.ts",
      "bootstrap-sql.ts",
      "emit-guards.ts",
      "cli.ts",
      "testing/index.ts",
    ]) {
      expect(localFiles.has(forbidden), `entry-tx.ts must not pull ${forbidden} at runtime`).toBe(
        false,
      );
    }
  });

  it("withScope (exec-with-scope.ts) stays decoupled from Graph, Projection/expr AST, and Transition compilers", () => {
    const { localFiles } = collectTransitiveRuntimeGraph("exec-with-scope.ts");
    for (const forbidden of [
      ...PROJECTION_AST_MODULES,
      "graph.ts",
      "exec-read.ts",
      "exec-transition.ts",
      "exec-atomic.ts",
      "exec-effects.ts",
      "compile-write.ts",
      "compile-cte.ts",
      "verify-schema.ts",
      "testing/index.ts",
    ]) {
      expect(
        localFiles.has(forbidden),
        `exec-with-scope.ts must not pull ${forbidden} at runtime`,
      ).toBe(false);
    }
  });

  it("@pgcanon/verify (entry-verify.ts) has zero runtime imports of Projection/expr AST, executors, or sql-fragment-check", () => {
    const { localFiles } = collectTransitiveRuntimeGraph("entry-verify.ts");
    for (const forbidden of [
      ...PROJECTION_AST_MODULES,
      "exec-read.ts",
      "exec-transition.ts",
      "exec-atomic.ts",
      "exec-with-scope.ts",
      "exec-queues.ts",
      "transition.ts",
      "transition-builder.ts",
      "sql-fragment-check.ts",
      "testing/index.ts",
    ]) {
      expect(
        localFiles.has(forbidden),
        `entry-verify.ts must not pull ${forbidden} at runtime`,
      ).toBe(false);
    }
  });

  it("@pgcanon/pgtest (testing/index.ts) stays decoupled from Graph, Projection/expr AST, and verifiers", () => {
    const { localFiles } = collectTransitiveRuntimeGraph("testing/index.ts");
    for (const forbidden of [
      ...PROJECTION_AST_MODULES,
      "graph.ts",
      "verify-schema.ts",
      "verify-reference.ts",
      "exec-with-scope.ts",
      "exec-transition.ts",
    ]) {
      expect(
        localFiles.has(forbidden),
        `testing/index.ts must not pull ${forbidden} at runtime`,
      ).toBe(false);
    }
  });

  it("pure compiler, diff, overlay, and codec modules never import pg, driver.ts, or fs", () => {
    const pureModules = [
      "catalog-diff.ts",
      "overlay.ts",
      "canonical-json.ts",
      "codecs.ts",
      "codec-shape.ts",
      "compile-locks.ts",
      "compile-write.ts",
      "compile-cte.ts",
      "format-sql.ts",
      "ast.ts",
    ] as const;

    for (const mod of pureModules) {
      const { localFiles, externalPackages } = collectTransitiveRuntimeGraph(mod);
      expect(localFiles.has("driver.ts"), `${mod} must not import driver.ts`).toBe(false);
      expect(externalPackages.has("pg"), `${mod} must not import pg`).toBe(false);
      expect(externalPackages.has("node:fs"), `${mod} must not import node:fs`).toBe(false);
      expect(
        externalPackages.has("node:fs/promises"),
        `${mod} must not import node:fs/promises`,
      ).toBe(false);
    }
  });

  it("modular entrypoints expose expected runtime APIs without cross-contamination", async () => {
    const tx = await import("../src/entry-tx.js");
    const verify = await import("../src/entry-verify.js");
    const pgtest = await import("../src/testing/index.js");
    const projection = await import("../src/entry-projection.js");

    expect(typeof tx.withScope).toBe("function");
    expect(typeof tx.asPgClient).toBe("function");
    expect(typeof tx.asTenant).toBe("function");
    expect("defineProjection" in tx).toBe(false);
    expect("verifyAgainstReference" in tx).toBe(false);

    expect(typeof verify.verifyAgainstReference).toBe("function");
    expect(typeof verify.diffCatalogSnapshots).toBe("function");
    expect(typeof verify.defineOverlay).toBe("function");
    expect(typeof verify.verifyOverlay).toBe("function");
    expect(typeof verify.introspectCatalogRaw).toBe("function");
    expect("defineProjection" in verify).toBe(false);
    expect("withScope" in verify).toBe(false);

    expect(typeof pgtest.prepareTemplateDatabase).toBe("function");
    expect(typeof pgtest.cloneTemplateDatabase).toBe("function");
    expect(typeof pgtest.waitUntilBlockedBy).toBe("function");

    expect(typeof projection.defineProjection).toBe("function");
    expect(typeof projection.run).toBe("function");
  });
});
