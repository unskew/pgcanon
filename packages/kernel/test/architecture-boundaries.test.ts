/**
 * Core invariant: Mechanically enforces ADR-001 through ADR-005 physical
 * package and module boundaries across `@pgcanon/core`, `@pgcanon/tx`,
 * `@pgcanon/verify`, `@pgcanon/pgtest`, and `@pgcanon/kernel` — verifying
 * `package.json` dependency graphs, zero bin-name collision, single `WeakSet`
 * scope brand identity, zero frozen-AST leakage into active packages, and zero
 * `pg` / filesystem I/O imports in pure modules.
 */

import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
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

function listTsFilesRecursive(dir: string): readonly string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) {
      out.push(...listTsFilesRecursive(full));
    } else if (entry.endsWith(".ts")) {
      out.push(full);
    }
  }
  return out;
}

function collectTransitiveRuntimeGraph(
  pkgName: string,
  entryRelPath: string,
): {
  readonly localFiles: ReadonlySet<string>;
  readonly externalPackages: ReadonlySet<string>;
} {
  const srcRoot = resolve(PACKAGES_DIR, pkgName, "src");
  const localFiles = new Set<string>();
  const externalPackages = new Set<string>();
  const queue = [resolve(srcRoot, entryRelPath)];
  const visited = new Set<string>();

  while (queue.length > 0) {
    const absPath = queue.pop();
    if (absPath === undefined || visited.has(absPath)) continue;
    visited.add(absPath);
    const rel = relative(srcRoot, absPath).replaceAll("\\", "/");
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

function readPkgJson(pkgDir: string): {
  readonly name: string;
  readonly version?: string;
  readonly private?: boolean;
  readonly license?: string;
  readonly dependencies?: Readonly<Record<string, string>>;
  readonly peerDependencies?: Readonly<Record<string, string>>;
  readonly bin?: Readonly<Record<string, string>>;
  readonly files?: readonly string[];
} {
  return JSON.parse(readFileSync(resolve(PACKAGES_DIR, pkgDir, "package.json"), "utf8")) as {
    readonly name: string;
    readonly version?: string;
    readonly private?: boolean;
    readonly license?: string;
    readonly dependencies?: Readonly<Record<string, string>>;
    readonly peerDependencies?: Readonly<Record<string, string>>;
    readonly bin?: Readonly<Record<string, string>>;
    readonly files?: readonly string[];
  };
}

describe("Physical package architecture boundaries (ADR-001 through ADR-005)", () => {
  it("enforces strict workspace package dependency graph and zero bin-name collision", () => {
    const core = readPkgJson("core");
    const tx = readPkgJson("tx");
    const verify = readPkgJson("verify");
    const pgtest = readPkgJson("pgtest");
    const kernel = readPkgJson("kernel");

    expect(Object.keys(core.dependencies ?? {}).sort()).toEqual(["@types/pg"]);
    expect(Object.keys(core.peerDependencies ?? {}).sort()).toEqual(["pg"]);
    expect(Object.keys(tx.dependencies ?? {}).sort()).toEqual(["@pgcanon/core"]);
    expect(Object.keys(tx.peerDependencies ?? {}).sort()).toEqual(["pg"]);
    expect(Object.keys(verify.dependencies ?? {}).sort()).toEqual(["@pgcanon/core", "pg"]);
    expect(Object.keys(pgtest.dependencies ?? {}).sort()).toEqual(["@pgcanon/core"]);
    expect(Object.keys(pgtest.peerDependencies ?? {}).sort()).toEqual(["pg"]);
    expect(Object.keys(kernel.dependencies ?? {}).sort()).toEqual([
      "@pgcanon/core",
      "@pgcanon/pgtest",
      "@pgcanon/tx",
      "@pgcanon/verify",
      "pg",
    ]);

    // Publishable packages use caret workspace range (`workspace:^`) so patch releases share ONE @pgcanon/core instance.
    for (const pkg of [tx, verify, pgtest]) {
      expect(pkg.dependencies?.["@pgcanon/core"]).toBe("workspace:^");
    }
    expect(kernel.private).toBe(true);
    for (const pkg of [core, tx, verify, pgtest]) {
      expect(pkg.private).not.toBe(true);
      expect(pkg.license).toBe("MIT");
    }

    // Zero bin collision: @pgcanon/verify owns `pgcanon`; @pgcanon/kernel owns `pgcanon-kernel`.
    expect(verify.bin).toEqual({ pgcanon: "dist/bin.js" });
    expect(kernel.bin).toEqual({ "pgcanon-kernel": "./dist/bin.js" });
    expect(core.bin).toBeUndefined();
    expect(tx.bin).toBeUndefined();
    expect(pgtest.bin).toBeUndefined();

    // Every publishable package explicitly declares `files` excluding src/, tests, and dangling source maps.
    for (const pkg of [core, pgtest]) {
      expect(pkg.files).toEqual(["dist", "!dist/**/*.map", "README.md", "LICENSE"]);
    }
    for (const pkg of [tx, verify]) {
      expect(pkg.files).toEqual([
        "dist",
        "!dist/**/*.map",
        "!dist/internal.*",
        "README.md",
        "LICENSE",
      ]);
    }
    expect(kernel.files).toEqual(["dist", "README.md"]);
  });

  it("@pgcanon/tx has zero runtime imports of kernel, verify, pgtest, Graph, Projection/expr, format-sql, or sql-fragment-check", () => {
    const txSrcDir = resolve(PACKAGES_DIR, "tx/src");
    const files = listTsFilesRecursive(txSrcDir);
    expect(files.length).toBeGreaterThanOrEqual(6);

    for (const file of files) {
      const specs = extractRuntimeImportSpecifiers(readFileSync(file, "utf8"), file);
      for (const spec of specs) {
        if (spec.startsWith(".")) continue;
        expect(
          spec === "@pgcanon/core" ||
            spec === "@pgcanon/core/internal" ||
            spec === "node:crypto" ||
            // Nested-transaction detection only (tx-nesting.ts); never an ambient connection.
            spec === "node:async_hooks",
          `packages/tx/src/${relative(txSrcDir, file)} has disallowed runtime import "${spec}"`,
        ).toBe(true);
      }
    }
  });

  it("@pgcanon/verify has zero runtime imports of kernel, tx, pgtest, Graph, Projection/expr, or executors", () => {
    const verifySrcDir = resolve(PACKAGES_DIR, "verify/src");
    const files = listTsFilesRecursive(verifySrcDir);
    expect(files.length).toBeGreaterThanOrEqual(9);

    const allowedExternals = new Set([
      "@pgcanon/core",
      "@pgcanon/core/internal",
      "node:crypto",
      "node:fs/promises",
      "node:path",
      "node:url",
      "node:util",
    ]);
    for (const file of files) {
      const specs = extractRuntimeImportSpecifiers(readFileSync(file, "utf8"), file);
      for (const spec of specs) {
        if (spec.startsWith(".")) continue;
        expect(
          allowedExternals.has(spec),
          `packages/verify/src/${relative(verifySrcDir, file)} has disallowed runtime import "${spec}"`,
        ).toBe(true);
      }
    }
  });

  it("@pgcanon/pgtest has zero runtime imports of kernel, tx, verify, Graph, or Projection/expr", () => {
    const pgtestSrcDir = resolve(PACKAGES_DIR, "pgtest/src");
    const files = listTsFilesRecursive(pgtestSrcDir);
    expect(files.length).toBeGreaterThanOrEqual(5);

    const allowedExternals = new Set([
      "@pgcanon/core",
      "@pgcanon/core/internal",
      "node:child_process",
      "node:crypto",
      "node:fs",
      "node:fs/promises",
      "node:net",
      "node:os",
      "node:path",
      "node:util",
    ]);
    for (const file of files) {
      const specs = extractRuntimeImportSpecifiers(readFileSync(file, "utf8"), file);
      for (const spec of specs) {
        if (spec.startsWith(".")) continue;
        expect(
          allowedExternals.has(spec),
          `packages/pgtest/src/${relative(pgtestSrcDir, file)} has disallowed runtime import "${spec}"`,
        ).toBe(true);
      }
    }
  });

  it("kernel subpaths (@pgcanon/kernel/tx and @pgcanon/kernel/verify) keep zero runtime Projection/expr AST leakage", () => {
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

    const txGraph = collectTransitiveRuntimeGraph("kernel", "entry-tx.ts");
    const verifyGraph = collectTransitiveRuntimeGraph("kernel", "entry-verify.ts");
    for (const mod of PROJECTION_AST_MODULES) {
      expect(txGraph.localFiles.has(mod), `kernel/entry-tx.ts must not pull ${mod}`).toBe(false);
      expect(verifyGraph.localFiles.has(mod), `kernel/entry-verify.ts must not pull ${mod}`).toBe(
        false,
      );
    }
    expect(
      verifyGraph.localFiles.has("sql-fragment-check.ts"),
      "kernel/entry-verify.ts must not pull sql-fragment-check.ts",
    ).toBe(false);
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

  it("pure compiler, diff, overlay, lock, and codec modules never import pg, driver.ts, fs, child_process, or net", () => {
    const pureTargets: readonly (readonly [string, string])[] = [
      ["core", "canonical-json.ts"],
      ["core", "codecs.ts"],
      ["core", "codec-shape.ts"],
      ["core", "contracts.ts"],
      ["core", "errors.ts"],
      ["core", "hash.ts"],
      ["core", "overlay.ts"],
      ["core", "scopes.ts"],
      ["core", "sql-ident.ts"],
      ["core", "sql-lex.ts"],
      ["tx", "overlay-locks.ts"],
      ["tx", "queue-descriptor.ts"],
      ["tx", "queue-compile.ts"],
      ["verify", "bootstrap-sql.ts"],
      ["verify", "catalog-diff.ts"],
      ["verify", "catalog-diff-helpers.ts"],
      ["verify", "catalog-partitions.ts"],
      ["verify", "catalog-privileges.ts"],
      ["verify", "catalog-relations.ts"],
      ["verify", "catalog-tuple-width.ts"],
      ["verify", "overlay.ts"],
      ["verify", "overlay-stubs.ts"],
      ["verify", "system-tables.ts"],
      ["kernel", "compile-locks.ts"],
      ["kernel", "compile-reconcile.ts"],
      ["kernel", "compile-write.ts"],
      ["kernel", "compile-cte.ts"],
      ["kernel", "expr.ts"],
      ["kernel", "format-sql.ts"],
      ["kernel", "sql-fragment-check.ts"],
      ["kernel", "standard-schema.ts"],
      ["kernel", "ast.ts"],
    ];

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

    for (const [pkg, mod] of pureTargets) {
      const { localFiles, externalPackages } = collectTransitiveRuntimeGraph(pkg, mod);
      expect(localFiles.has("driver.ts"), `${pkg}/${mod} must not import driver.ts`).toBe(false);
      for (const ext of forbiddenExternals) {
        expect(externalPackages.has(ext), `${pkg}/${mod} must not import ${ext}`).toBe(false);
      }
    }

    const diffGraph = collectTransitiveRuntimeGraph("verify", "catalog-diff.ts");
    expect(
      diffGraph.localFiles.has("catalog-introspect-raw.ts"),
      "verify/catalog-diff.ts must not transitively import catalog-introspect-raw.ts",
    ).toBe(false);
  });

  it("shares ONE physical WeakSet scope brand across @pgcanon/core, @pgcanon/tx, and @pgcanon/kernel, with clean API separation", async () => {
    const core = await import("@pgcanon/core");
    const tx = await import("@pgcanon/tx");
    const verify = await import("@pgcanon/verify");
    const pgtest = await import("@pgcanon/pgtest");
    const kernel = await import("../src/index.js");
    const projection = await import("../src/entry-projection.js");

    const tenantId = "01960000-0000-7000-8000-000000000001";
    const userId = "01960000-0000-7000-8000-000000000002";
    const sCore = core.asTenant(tenantId, userId);
    const sTx = tx.asTenant(tenantId, userId);
    const sKernel = kernel.asTenant(tenantId, userId);
    expect(core.isValidScope(sTx)).toBe(true);
    expect(tx.isValidScope(sCore)).toBe(true);
    expect(tx.isValidScope(sKernel)).toBe(true);
    expect(kernel.isValidScope(sTx)).toBe(true);

    // Lean @pgcanon/tx surface (no Graph/Projection/Transition/verifySchema)
    expect(typeof tx.withScope).toBe("function");
    expect(typeof tx.asPgClient).toBe("function");
    expect(typeof tx.defineQueue).toBe("function");
    expect(typeof tx.queueFromOverlay).toBe("function");
    expect(typeof tx.planOverlayLockOrder).toBe("function");
    expect(typeof tx.compileOverlayLock).toBe("function");
    expect(typeof tx.acquireLocks).toBe("function");
    expect("defineProjection" in tx).toBe(false);
    expect("defineGraph" in tx).toBe(false);
    expect("transition" in tx).toBe(false);
    expect("verifyAgainstReference" in tx).toBe(false);

    // Lean @pgcanon/verify surface (no Graph/Projection/verifySchema/withScope)
    expect(typeof verify.verifyAgainstReference).toBe("function");
    expect(typeof verify.diffCatalogSnapshots).toBe("function");
    expect(typeof verify.defineOverlay).toBe("function");
    expect(typeof verify.verifyOverlay).toBe("function");
    expect(typeof verify.introspectCatalogRaw).toBe("function");
    expect(typeof verify.emitBootstrapSql).toBe("function");
    expect("defineProjection" in verify).toBe(false);
    expect("defineGraph" in verify).toBe(false);
    expect("verifySchema" in verify).toBe(false);
    expect("withScope" in verify).toBe(false);

    // Standalone @pgcanon/pgtest surface
    expect(typeof pgtest.prepareTemplateDatabase).toBe("function");
    expect(typeof pgtest.cloneTemplateDatabase).toBe("function");
    expect(typeof pgtest.waitUntilBlockedBy).toBe("function");

    // Frozen projection companion
    expect(typeof projection.defineProjection).toBe("function");
    expect(typeof projection.run).toBe("function");
  });
});
