/**
 * Core invariant: Mechanically enforces ADR-001 through ADR-005 module and
 * package boundaries across `@pgcanon/tx`, `@pgcanon/verify`, `@pgcanon/pgtest`,
 * and pure compiler/diff modules — ensuring zero runtime leakage of the frozen
 * `Projection` / `expr` AST into `@pgcanon/tx` or `@pgcanon/verify`, and zero
 * `pg` / filesystem I/O imports in pure modules.
 */

import { readdirSync, readFileSync } from "node:fs";
import { dirname, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const KERNEL_SRC_DIR = resolve(THIS_DIR, "../src");
const PACKAGES_DIR = resolve(THIS_DIR, "../..");

/**
 * Extracts runtime module specifiers using TypeScript's real AST parser,
 * skipping `import type ...`, `export type ...`, and all-type-only named
 * imports/exports, ignoring comments and template/string literals, and
 * catching static imports/exports, `import = require(...)`, dynamic
 * `import(...)`, and `require(...)` calls.
 */
function extractRuntimeImportSpecifiers(source: string, fileName: string): readonly string[] {
  const sf = ts.createSourceFile(fileName, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const specifiers: string[] = [];

  const visit = (node: ts.Node): void => {
    if (ts.isImportDeclaration(node)) {
      const clause = node.importClause;
      const isTypeOnly =
        clause?.isTypeOnly === true ||
        (clause !== undefined &&
          clause.name === undefined &&
          clause.namedBindings !== undefined &&
          ts.isNamedImports(clause.namedBindings) &&
          clause.namedBindings.elements.length > 0 &&
          clause.namedBindings.elements.every((el) => el.isTypeOnly));
      if (!isTypeOnly && ts.isStringLiteral(node.moduleSpecifier)) {
        specifiers.push(node.moduleSpecifier.text);
      }
      return;
    }

    if (ts.isExportDeclaration(node)) {
      const isTypeOnly =
        node.isTypeOnly ||
        (node.exportClause !== undefined &&
          ts.isNamedExports(node.exportClause) &&
          node.exportClause.elements.length > 0 &&
          node.exportClause.elements.every((el) => el.isTypeOnly));
      if (
        !isTypeOnly &&
        node.moduleSpecifier !== undefined &&
        ts.isStringLiteral(node.moduleSpecifier)
      ) {
        specifiers.push(node.moduleSpecifier.text);
      }
      return;
    }

    if (
      ts.isImportEqualsDeclaration(node) &&
      !node.isTypeOnly &&
      ts.isExternalModuleReference(node.moduleReference) &&
      ts.isStringLiteral(node.moduleReference.expression)
    ) {
      specifiers.push(node.moduleReference.expression.text);
      return;
    }

    if (ts.isCallExpression(node)) {
      const isDynamicImport = node.expression.kind === ts.SyntaxKind.ImportKeyword;
      const isRequireCall = ts.isIdentifier(node.expression) && node.expression.text === "require";
      const firstArg = node.arguments[0];
      if (
        (isDynamicImport || isRequireCall) &&
        firstArg !== undefined &&
        ts.isStringLiteralLike(firstArg)
      ) {
        specifiers.push(firstArg.text);
      }
    }

    ts.forEachChild(node, visit);
  };

  visit(sf);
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
    for (const spec of extractRuntimeImportSpecifiers(src, absPath)) {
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

  it("AST import extractor catches dynamic import()/require() and ignores comments/templates/type-only imports", () => {
    const sample = `
      // import "fake-comment"
      /* export { foo } from "fake-block" */
      import type { A } from "./type-only.js";
      import { type B, type C } from "./named-type-only.js";
      export type { D } from "./export-type.js";
      export { type E } from "./named-export-type.js";
      const text = \`import "fake-template"\`;
      import "./side-effect.js";
      import { real, type T } from "./mixed.js";
      const dyn = import("./dynamic.js");
      const req = require("./cjs.js");
      void text; void dyn; void req;
    `;
    expect(extractRuntimeImportSpecifiers(sample, "sample.ts")).toEqual([
      "./side-effect.js",
      "./mixed.js",
      "./dynamic.js",
      "./cjs.js",
    ]);
  });

  it("pure compiler, diff, overlay, and codec modules never import pg, driver.ts, fs, child_process, or net", () => {
    const pureModules = [
      "catalog-diff.ts",
      "overlay.ts",
      "overlay-locks.ts",
      "canonical-json.ts",
      "codecs.ts",
      "codec-shape.ts",
      "compile-locks.ts",
      "compile-reconcile.ts",
      "compile-write.ts",
      "compile-cte.ts",
      "expr.ts",
      "format-sql.ts",
      "sql-ident.ts",
      "sql-fragment-check.ts",
      "types/standard-schema.ts",
      "ast.ts",
    ] as const;

    const forbiddenExternals = [
      "pg",
      "node:fs",
      "fs",
      "node:fs/promises",
      "fs/promises",
      "node:child_process",
      "child_process",
      "node:net",
      "net",
    ] as const;

    for (const mod of pureModules) {
      const { localFiles, externalPackages } = collectTransitiveRuntimeGraph(mod);
      expect(localFiles.has("driver.ts"), `${mod} must not import driver.ts`).toBe(false);
      for (const ext of forbiddenExternals) {
        expect(externalPackages.has(ext), `${mod} must not import ${ext}`).toBe(false);
      }
    }

    const diffGraph = collectTransitiveRuntimeGraph("catalog-diff.ts");
    expect(
      diffGraph.localFiles.has("catalog-introspect.ts"),
      "catalog-diff.ts must not transitively import catalog-introspect.ts",
    ).toBe(false);
    expect(
      diffGraph.localFiles.has("verify-checks-security.ts"),
      "catalog-diff.ts must not transitively import verify-checks-security.ts",
    ).toBe(false);
  });

  it("thin wrapper packages (@pgcanon/tx, @pgcanon/verify, @pgcanon/pgtest) only re-export their scoped entrypoints", () => {
    const allowedByPkg: Readonly<Record<string, readonly string[]>> = {
      tx: ["@pgcanon/kernel/tx"],
      verify: ["@pgcanon/kernel/verify", "@pgcanon/kernel/cli", "./cli.js"],
      pgtest: ["@pgcanon/kernel/pgtest"],
    };

    for (const [pkg, allowed] of Object.entries(allowedByPkg)) {
      const srcDir = resolve(PACKAGES_DIR, pkg, "src");
      const files = readdirSync(srcDir).filter((f) => f.endsWith(".ts"));
      expect(files.length, `packages/${pkg}/src must contain source files`).toBeGreaterThan(0);
      for (const file of files) {
        const abs = resolve(srcDir, file);
        const specs = extractRuntimeImportSpecifiers(readFileSync(abs, "utf8"), abs);
        for (const spec of specs) {
          expect(
            allowed.includes(spec),
            `packages/${pkg}/src/${file} has unexpected runtime import ${spec}`,
          ).toBe(true);
        }
      }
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
    expect(typeof tx.defineQueue).toBe("function");
    expect(typeof tx.queueFromOverlay).toBe("function");
    expect(typeof tx.planOverlayLockOrder).toBe("function");
    expect(typeof tx.compileOverlayLock).toBe("function");
    expect(typeof tx.acquireLocks).toBe("function");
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
