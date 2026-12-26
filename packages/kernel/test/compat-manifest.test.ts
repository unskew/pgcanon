/**
 * Core invariant: Every `*.test.ts` file matched by `vitest.config.ts` is explicitly
 * classified in `COMPAT_TEST_MANIFEST` (`pristine`, `suite`, or `excluded` with a
 * non-empty reason), with zero duplicates, zero overlaps, zero globs, and zero stale
 * entries — so moving or adding a test file can never silently drop PostgreSQL
 * 15/16/17/19 compatibility coverage.
 */

import { execFile } from "node:child_process";
import { existsSync, readdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { describe, expect, it } from "vitest";
import { COMPAT_TEST_MANIFEST, resolveCompatConfig } from "../../../vitest.compat.config.js";
import vitestConfig from "../../../vitest.config.js";

const runExecFile = promisify(execFile);

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(THIS_DIR, "../../..");
const EXPECTED_ROOT_GLOBS = [
  "packages/*/test/**/*.test.ts",
  "examples/*/test/**/*.test.ts",
  "rosetta/*/test/**/*.test.ts",
] as const;

function collectTestFilesUnder(relDir: string): string[] {
  const absDir = join(REPO_ROOT, relDir);
  if (!existsSync(absDir)) return [];
  const found: string[] = [];
  for (const entry of readdirSync(absDir, { withFileTypes: true })) {
    const childRel = `${relDir}/${entry.name}`;
    if (entry.isDirectory()) {
      if (entry.name === "node_modules") continue;
      found.push(...collectTestFilesUnder(childRel));
    } else if (entry.isFile() && entry.name.endsWith(".test.ts")) {
      found.push(childRel);
    }
  }
  return found;
}

function discoverWorkspaceTestFiles(): string[] {
  const discovered: string[] = [];
  for (const root of ["packages", "examples", "rosetta"] as const) {
    const absRoot = join(REPO_ROOT, root);
    if (!existsSync(absRoot)) continue;
    for (const pkg of readdirSync(absRoot, { withFileTypes: true })) {
      if (!pkg.isDirectory()) continue;
      discovered.push(...collectTestFilesUnder(`${root}/${pkg.name}/test`));
    }
  }
  return discovered.sort();
}

describe("vitest.compat.config.ts explicit test manifest", () => {
  it("matches vitest.config.ts discovery roots", () => {
    expect(vitestConfig.test?.include).toEqual([...EXPECTED_ROOT_GLOBS]);
  });

  it("classifies every *.test.ts file exactly once with no globs, duplicates, stale entries, or blank reasons", () => {
    const diskFiles = discoverWorkspaceTestFiles();
    const diskSet = new Set(diskFiles);

    const pristine: readonly string[] = COMPAT_TEST_MANIFEST.pristine;
    const suite: readonly string[] = COMPAT_TEST_MANIFEST.suite;
    const excludedEntries = Object.entries(COMPAT_TEST_MANIFEST.excluded);

    const duplicates: string[] = [];
    const seenInBucket = (label: string, items: readonly string[]) => {
      const seen = new Set<string>();
      for (const item of items) {
        if (seen.has(item)) duplicates.push(`${label}: ${item}`);
        seen.add(item);
      }
      return seen;
    };

    const pristineSet = seenInBucket("pristine", pristine);
    const suiteSet = seenInBucket("suite", suite);
    const excludedSet = seenInBucket(
      "excluded",
      excludedEntries.map(([path]) => path),
    );
    expect(duplicates, `Duplicate manifest entries: ${duplicates.join(", ")}`).toEqual([]);

    const overlaps: string[] = [];
    for (const path of pristineSet) {
      if (suiteSet.has(path)) overlaps.push(`pristine & suite: ${path}`);
      if (excludedSet.has(path)) overlaps.push(`pristine & excluded: ${path}`);
    }
    for (const path of suiteSet) {
      if (excludedSet.has(path)) overlaps.push(`suite & excluded: ${path}`);
    }
    expect(overlaps, `Overlapping manifest entries: ${overlaps.join(", ")}`).toEqual([]);

    const allManifestPaths = [...pristineSet, ...suiteSet, ...excludedSet].sort();
    const invalidPaths = allManifestPaths.filter(
      (p) => p.startsWith("./") || p.startsWith("/") || p.includes("\\") || /[*?[\]{}]/.test(p),
    );
    expect(invalidPaths, `Non-explicit or glob manifest paths: ${invalidPaths.join(", ")}`).toEqual(
      [],
    );

    const blankReasons = excludedEntries
      .filter(([, reason]) => reason.trim().length === 0)
      .map(([path]) => path);
    expect(blankReasons, `Excluded entries missing a reason: ${blankReasons.join(", ")}`).toEqual(
      [],
    );

    const stale = allManifestPaths.filter((p) => !diskSet.has(p));
    expect(stale, `Stale manifest entries not found on disk: ${stale.join(", ")}`).toEqual([]);

    const manifestSet = new Set(allManifestPaths);
    const unclassified = diskFiles.filter((p) => !manifestSet.has(p));
    expect(
      unclassified,
      `Unclassified test files missing from COMPAT_TEST_MANIFEST in vitest.compat.config.ts: ${unclassified.join(", ")}`,
    ).toEqual([]);
  });

  it("treats only PGCANON_TEST_PRISTINE=1 as pristine mode and clears inherited env in test-compat.mjs (PG-J28)", async () => {
    expect(resolveCompatConfig({})).toMatchObject({
      pristine: false,
      include: [...COMPAT_TEST_MANIFEST.suite],
    });
    expect(resolveCompatConfig({ PGCANON_TEST_PRISTINE: "0" })).toMatchObject({
      pristine: false,
      include: [...COMPAT_TEST_MANIFEST.suite],
    });
    expect(resolveCompatConfig({ PGCANON_TEST_PRISTINE: "" })).toMatchObject({
      pristine: false,
      include: [...COMPAT_TEST_MANIFEST.suite],
    });
    expect(resolveCompatConfig({ PGCANON_TEST_PRISTINE: "1" })).toMatchObject({
      pristine: true,
      include: [...COMPAT_TEST_MANIFEST.pristine],
      globalSetup: [],
    });

    const scriptPath = join(REPO_ROOT, "scripts/test-compat.mjs");
    const { stdout } = await runExecFile(process.execPath, [scriptPath, "--dry-run"], {
      env: {
        ...process.env,
        PGCANON_TEST_PRISTINE: "0",
        VITEST_MAX_WORKERS: "1",
      },
    });
    const dryRun = JSON.parse(stdout) as {
      readonly pristine: {
        readonly expectedFiles: readonly string[];
        readonly PGCANON_TEST_PRISTINE: string | null;
        readonly VITEST_MAX_WORKERS: string | null;
      };
      readonly suite: {
        readonly expectedFiles: readonly string[];
        readonly PGCANON_TEST_PRISTINE: string | null;
        readonly VITEST_MAX_WORKERS: string | null;
      };
    };
    expect(dryRun.pristine.PGCANON_TEST_PRISTINE).toBe("1");
    expect(dryRun.pristine.VITEST_MAX_WORKERS).toBe("1");
    expect(dryRun.pristine.expectedFiles).toEqual([...COMPAT_TEST_MANIFEST.pristine]);
    expect(dryRun.suite.PGCANON_TEST_PRISTINE).toBeNull();
    expect(dryRun.suite.VITEST_MAX_WORKERS).toBeNull();
    expect(dryRun.suite.expectedFiles).toEqual([...COMPAT_TEST_MANIFEST.suite]);

    const firstPristine = COMPAT_TEST_MANIFEST.pristine[0];
    if (firstPristine === undefined) {
      throw new Error("COMPAT_TEST_MANIFEST.pristine must not be empty");
    }
    await expect(
      runExecFile(process.execPath, [
        "--input-type=module",
        "-e",
        [
          `import { verifyCompatBucketReport } from ${JSON.stringify(`file://${scriptPath}`)};`,
          `verifyCompatBucketReport("suite", { testResults: [{ name: ${JSON.stringify(join(REPO_ROOT, firstPristine))} }] }, ${JSON.stringify([...COMPAT_TEST_MANIFEST.suite])}, ${JSON.stringify(REPO_ROOT)});`,
        ].join("\n"),
      ]),
    ).rejects.toThrow(/executed 1 test file\(s\), expected/);
  });
});
