#!/usr/bin/env node
/**
 * Zero-dependency lockstep release helper for the 4 publishable packages:
 * `@pgcanon/core`, `@pgcanon/pgtest`, `@pgcanon/tx`, and `@pgcanon/verify`
 * (`@pgcanon/kernel`, `examples/*`, and `rosetta/*` remain private).
 *
 * Usage:
 *   node scripts/release.mjs --check [--allow-dirty] [--skip-tests] [--skip-compat]
 *   node scripts/release.mjs <semver> [--dry-run] [--commit] [--tag] [--allow-dirty] [--skip-tests] [--skip-compat]
 *
 * Never publishes automatically — always prints the exact `pnpm publish` command
 * after all gates and `publish --dry-run` succeed. With `--dry-run`, the four
 * `package.json` manifests are always restored afterward without committing,
 * tagging, or publishing.
 */

import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { parseArgs } from "node:util";

const PUBLISHABLE_PACKAGES = [
  { name: "@pgcanon/core", dir: "packages/core" },
  { name: "@pgcanon/pgtest", dir: "packages/pgtest" },
  { name: "@pgcanon/tx", dir: "packages/tx" },
  { name: "@pgcanon/verify", dir: "packages/verify" },
];

const PUBLISHABLE_DIR_SET = new Set(PUBLISHABLE_PACKAGES.map((p) => p.dir));
const WORKSPACE_ROOTS = ["packages", "examples", "rosetta"];

function enumeratePrivateWorkspaceDirs() {
  const dirs = [];
  for (const root of WORKSPACE_ROOTS) {
    const absRoot = resolve(root);
    if (!existsSync(absRoot)) continue;
    for (const entry of readdirSync(absRoot, { withFileTypes: true })) {
      if (!entry.isDirectory()) continue;
      const rel = `${root}/${entry.name}`;
      if (PUBLISHABLE_DIR_SET.has(rel)) continue;
      if (existsSync(join(absRoot, entry.name, "package.json"))) {
        dirs.push(rel);
      }
    }
  }
  return dirs.sort();
}

// Strict SemVer 2.0.0 validation (no leading zeros on numeric identifiers).
const SEMVER_RE =
  /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*)?(?:\+[0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*)?$/;
const PUBLISH_FILTER_ARGS = PUBLISHABLE_PACKAGES.flatMap((p) => ["--filter", p.name]);

function run(cmd, args) {
  console.log(`\n$ ${cmd} ${args.join(" ")}`);
  execFileSync(cmd, args, { stdio: "inherit" });
}

function capture(cmd, args) {
  return execFileSync(cmd, args, { encoding: "utf8" }).trim();
}

function readManifest(dir) {
  const path = resolve(dir, "package.json");
  const raw = readFileSync(path, "utf8");
  return { path, raw, data: JSON.parse(raw) };
}

function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

const { values, positionals } = parseArgs({
  args: process.argv.slice(2),
  strict: true,
  allowPositionals: true,
  options: {
    check: { type: "boolean", default: false },
    "dry-run": { type: "boolean", default: false },
    commit: { type: "boolean", default: false },
    tag: { type: "boolean", default: false },
    "allow-dirty": { type: "boolean", default: false },
    "skip-tests": { type: "boolean", default: false },
    "skip-compat": { type: "boolean", default: false },
    help: { type: "boolean", short: "h", default: false },
  },
});

if (values.help || (!values.check && positionals.length === 0)) {
  console.log(`Usage:
  node scripts/release.mjs --check [--allow-dirty] [--skip-tests] [--skip-compat]
  node scripts/release.mjs <semver> [--dry-run] [--commit] [--tag] [--allow-dirty] [--skip-tests] [--skip-compat]

Manages lockstep versions across @pgcanon/{core,pgtest,tx,verify}.
Never runs \`pnpm publish\` automatically; always verifies manifests, CHANGELOG,
clean build, typecheck, lint, live tests on every supported PostgreSQL
major (18 locally, the rest in Docker or Podman), and \`publish --dry-run\` first.
With \`--dry-run\`, validates and runs the full gate at <semver>, then restores
the 4 package.json manifests without committing, tagging, or publishing.`);
  process.exit(values.help ? 0 : 2);
}

if (positionals.length > 1) {
  console.error(`Error: unexpected extra positional arguments: ${positionals.slice(1).join(" ")}`);
  process.exit(2);
}

if (values.check && positionals.length > 0) {
  console.error("Error: pass either --check or a target <semver>, not both.");
  process.exit(2);
}

if (values["dry-run"] && values.check) {
  console.error("Error: --dry-run cannot be combined with --check.");
  process.exit(2);
}

if (values["dry-run"] && (values.commit || values.tag)) {
  console.error("Error: --dry-run cannot be combined with --commit or --tag.");
  process.exit(2);
}

if (values.check && (values.commit || values.tag)) {
  console.error("Error: --commit and --tag cannot be combined with --check.");
  process.exit(2);
}

if (values.tag && !values.commit) {
  console.error("Error: --tag requires --commit.");
  process.exit(2);
}

const targetVersion = positionals[0];
if (targetVersion !== undefined && !SEMVER_RE.test(targetVersion)) {
  console.error(`Error: invalid SemVer 2.0.0 version "${targetVersion}".`);
  process.exit(2);
}

if (values["allow-dirty"] && (values.commit || values.tag)) {
  console.error("Error: --allow-dirty cannot be combined with --commit or --tag.");
  process.exit(2);
}

if (!values["allow-dirty"]) {
  const status = capture("git", ["status", "--porcelain"]);
  if (status.length > 0) {
    console.error("Error: working tree is not clean. Commit or stash changes (or pass --allow-dirty).");
    process.exit(2);
  }
}

const manifests = PUBLISHABLE_PACKAGES.map((pkg) => ({
  ...pkg,
  ...readManifest(pkg.dir),
}));

// Verify EVERY non-publishable workspace package across packages/*, examples/*,
// and rosetta/* remains strictly private (zero hardcoded omission drift).
const privatePackageNames = new Set();
for (const dir of enumeratePrivateWorkspaceDirs()) {
  const manifest = readManifest(dir);
  if (manifest.data.private !== true) {
    console.error(`Error: ${dir}/package.json must keep "private": true.`);
    process.exit(1);
  }
  if (typeof manifest.data.name === "string" && manifest.data.name.length > 0) {
    privatePackageNames.add(manifest.data.name);
  }
}

// Verify every publishable package matches its expected name, is explicitly public,
// and has zero runtime/peer/optional dependencies on private workspace packages.
const PUBLISHABLE_NAME_SET = new Set(PUBLISHABLE_PACKAGES.map((p) => p.name));
for (const m of manifests) {
  if (m.data.name !== m.name) {
    console.error(
      `Error: ${m.dir}/package.json declares name ${JSON.stringify(m.data.name)} (expected ${JSON.stringify(m.name)}).`,
    );
    process.exit(1);
  }
  if (m.data.private === true) {
    console.error(`Error: publishable package ${m.name} still has "private": true.`);
    process.exit(1);
  }
  if (m.data.publishConfig?.access !== "public") {
    console.error(`Error: publishable package ${m.name} must set publishConfig.access = "public".`);
    process.exit(1);
  }
  for (const field of ["dependencies", "peerDependencies", "optionalDependencies"]) {
    const deps = m.data[field];
    if (deps && typeof deps === "object") {
      for (const depName of Object.keys(deps)) {
        if (
          privatePackageNames.has(depName) ||
          (depName.startsWith("@pgcanon/") && !PUBLISHABLE_NAME_SET.has(depName))
        ) {
          console.error(
            `Error: publishable package ${m.name} lists private/unpublishable package "${depName}" in ${field}.`,
          );
          process.exit(1);
        }
      }
    }
  }
}

const releaseVersion = targetVersion ?? manifests[0].data.version;

if (values.check) {
  const versions = new Set(manifests.map((m) => m.data.version));
  if (versions.size !== 1) {
    console.error(
      `Error: publishable packages are out of lockstep: ${manifests.map((m) => `${m.name}@${m.data.version}`).join(", ")}`,
    );
    process.exit(1);
  }
  console.log(`Lockstep version OK: ${[...versions][0]} across ${manifests.map((m) => m.name).join(", ")}`);
}

// Validate CHANGELOG.md BEFORE writing any manifest changes so preflight failures
// never leave a dirty working tree behind.
const changelogPath = resolve("CHANGELOG.md");
if (!existsSync(changelogPath)) {
  console.error("Error: CHANGELOG.md is missing.");
  process.exit(1);
}
const changelogText = readFileSync(changelogPath, "utf8");
const headingRe = new RegExp(
  `^## \\[${escapeRegExp(releaseVersion)}\\]\\s+-\\s+\\d{4}-\\d{2}-\\d{2}\\s*$`,
  "m",
);
if (!headingRe.test(changelogText)) {
  console.error(
    `Error: CHANGELOG.md does not contain a "## [${releaseVersion}] - YYYY-MM-DD" release heading.`,
  );
  process.exit(1);
}

// A new version ships everything on this commit, so nothing may still be listed as unreleased.
const unreleased = /^## \[Unreleased\][^\n]*\n([\s\S]*?)(?=^## \[|(?![\s\S]))/m.exec(changelogText)?.[1];
if (targetVersion !== undefined && unreleased !== undefined && unreleased.trim() !== "") {
  console.error(
    `Error: CHANGELOG.md still lists changes under "## [Unreleased]". Move them under "## [${targetVersion}]" first.`,
  );
  process.exit(1);
}

if (targetVersion !== undefined && values.tag) {
  const tagName = `v${targetVersion}`;
  const existingTag = capture("git", ["tag", "--list", tagName]);
  if (existingTag === tagName) {
    console.error(`Error: git tag "${tagName}" already exists.`);
    process.exit(1);
  }
}

const writtenManifests = [];
let gateFailed = false;
function restoreManifests(bestEffort) {
  for (const m of writtenManifests) {
    try {
      writeFileSync(m.path, m.raw, "utf8");
    } catch (restoreErr) {
      if (!bestEffort) throw restoreErr;
    }
  }
}

try {
  if (targetVersion !== undefined) {
    for (const m of manifests) {
      m.data.version = targetVersion;
      writtenManifests.push(m);
      writeFileSync(m.path, `${JSON.stringify(m.data, null, 2)}\n`, "utf8");
      console.log(`Updated ${m.name} -> ${targetVersion}`);
    }
  }
  // Explicitly purge every workspace package's `dist/` and `tsconfig.tsbuildinfo`
  // before building (`tsc -b --clean` only deletes outputs of currently configured
  // source files and can leave obsolete `.js`/`.d.ts` files from deleted/renamed modules).
  for (const dir of [...PUBLISHABLE_PACKAGES.map((p) => p.dir), ...enumeratePrivateWorkspaceDirs()]) {
    rmSync(resolve(dir, "dist"), { recursive: true, force: true });
    rmSync(resolve(dir, "tsconfig.tsbuildinfo"), { force: true });
  }
  run("pnpm", ["exec", "tsc", "-b", "--clean"]);
  run("pnpm", ["build"]);
  run("pnpm", ["run", "typecheck:tests"]);
  run("pnpm", ["lint"]);
  if (!values["skip-tests"]) {
    run("pnpm", ["test"]);
    if (!values["skip-compat"]) run("pnpm", ["test:compat"]);
  }
  run("pnpm", ["-r", ...PUBLISH_FILTER_ARGS, "publish", "--dry-run", "--no-git-checks"]);
} catch (err) {
  gateFailed = true;
  throw err;
} finally {
  if (writtenManifests.length > 0 && (gateFailed || values["dry-run"])) {
    restoreManifests(gateFailed);
    if (gateFailed) {
      console.error("\nRelease gate failed; restored original package.json manifests.");
    } else {
      console.log(
        "\nDry-run complete; restored original package.json manifests (no commit, tag, or publish performed).",
      );
    }
  }
}

if (!values["dry-run"] && targetVersion !== undefined && values.commit) {
  run("git", ["add", ...manifests.map((m) => resolve(m.dir, "package.json"))]);
  let hasStagedDiff = false;
  try {
    execFileSync("git", ["diff", "--cached", "--quiet"], { stdio: "ignore" });
  } catch (diffErr) {
    if (diffErr && typeof diffErr === "object" && "status" in diffErr && diffErr.status === 1) {
      hasStagedDiff = true;
    } else {
      throw diffErr;
    }
  }
  if (hasStagedDiff) {
    run("git", ["commit", "-m", `Release v${targetVersion}`]);
  } else {
    console.log(`\nManifests already at ${targetVersion}; skipping empty release commit.`);
  }
  if (values.tag) {
    run("git", ["tag", "-a", `v${targetVersion}`, "-m", `pgcanon v${targetVersion}`]);
  }
}

if (values["dry-run"]) {
  const scopeNote = values["skip-tests"]
    ? "partial dry-run finished (WARNING: live PostgreSQL tests were SKIPPED via --skip-tests)"
    : values["skip-compat"]
      ? "partial dry-run finished (WARNING: only one PostgreSQL major was tested via --skip-compat)"
      : "full dry-run verification passed";
  console.log(
    `\nRelease v${releaseVersion} ${scopeNote}; original package.json manifests restored (zero commits, tags, or publishes performed).`,
  );
  console.log("Next manual steps to cut the release:");
  console.log(`  node scripts/release.mjs ${releaseVersion} --commit --tag`);
  console.log(`  pnpm -r ${PUBLISH_FILTER_ARGS.join(" ")} publish`);
} else {
  if (values["skip-tests"]) {
    console.log(
      `\nRelease v${releaseVersion} partial checks finished (WARNING: live PostgreSQL tests were SKIPPED via --skip-tests).`,
    );
  } else if (values["skip-compat"]) {
    console.log(
      `\nRelease v${releaseVersion} partial checks finished (WARNING: only one PostgreSQL major was tested via --skip-compat).`,
    );
  } else {
    console.log(`\nRelease v${releaseVersion} full verification passed!`);
  }
  console.log(
    "Next manual steps (after verifying `npm whoami`, @pgcanon org access, and public GitHub repo visibility):",
  );
  console.log(`  pnpm -r ${PUBLISH_FILTER_ARGS.join(" ")} publish`);
}
