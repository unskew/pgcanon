#!/usr/bin/env node
/**
 * Zero-dependency lockstep release helper for the 4 publishable `0.1.x` packages:
 * `@pgcanon/core`, `@pgcanon/pgtest`, `@pgcanon/tx`, and `@pgcanon/verify`
 * (`@pgcanon/kernel` remains private).
 *
 * Usage:
 *   node scripts/release.mjs --check [--allow-dirty] [--skip-tests]
 *   node scripts/release.mjs <semver> [--commit] [--tag] [--allow-dirty] [--skip-tests]
 *
 * Never publishes automatically — always prints the exact `pnpm publish` command
 * after all gates and `publish --dry-run` succeed.
 */

import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { parseArgs } from "node:util";

const PUBLISHABLE_PACKAGES = [
  { name: "@pgcanon/core", dir: "packages/core" },
  { name: "@pgcanon/pgtest", dir: "packages/pgtest" },
  { name: "@pgcanon/tx", dir: "packages/tx" },
  { name: "@pgcanon/verify", dir: "packages/verify" },
];

const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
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
  return { path, data: JSON.parse(readFileSync(path, "utf8")) };
}

const { values, positionals } = parseArgs({
  args: process.argv.slice(2),
  strict: true,
  allowPositionals: true,
  options: {
    check: { type: "boolean", default: false },
    commit: { type: "boolean", default: false },
    tag: { type: "boolean", default: false },
    "allow-dirty": { type: "boolean", default: false },
    "skip-tests": { type: "boolean", default: false },
    help: { type: "boolean", short: "h", default: false },
  },
});

if (values.help || (!values.check && positionals.length === 0)) {
  console.log(`Usage:
  node scripts/release.mjs --check [--allow-dirty] [--skip-tests]
  node scripts/release.mjs <semver> [--commit] [--tag] [--allow-dirty] [--skip-tests]

Manages lockstep versions across @pgcanon/{core,pgtest,tx,verify}.
Never runs \`pnpm publish\` automatically; always verifies build, typecheck, lint,
live PG 18 tests, and \`publish --dry-run\` first.`);
  process.exit(values.help ? 0 : 2);
}

if (values.check && positionals.length > 0) {
  console.error("Error: pass either --check or a target <semver>, not both.");
  process.exit(2);
}

const targetVersion = positionals[0];
if (targetVersion !== undefined && !SEMVER_RE.test(targetVersion)) {
  console.error(`Error: invalid SemVer version "${targetVersion}".`);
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

// Verify @pgcanon/kernel stays private.
const kernelManifest = readManifest("packages/kernel");
if (kernelManifest.data.private !== true) {
  console.error('Error: packages/kernel/package.json must keep "private": true.');
  process.exit(1);
}

if (values.check) {
  const versions = new Set(manifests.map((m) => m.data.version));
  if (versions.size !== 1) {
    console.error(
      `Error: publishable packages are out of lockstep: ${manifests.map((m) => `${m.name}@${m.data.version}`).join(", ")}`,
    );
    process.exit(1);
  }
  for (const m of manifests) {
    if (m.data.private === true) {
      console.error(`Error: publishable package ${m.name} still has "private": true.`);
      process.exit(1);
    }
  }
  console.log(`Lockstep version OK: ${[...versions][0]} across ${manifests.map((m) => m.name).join(", ")}`);
} else if (targetVersion !== undefined) {
  for (const m of manifests) {
    m.data.version = targetVersion;
    writeFileSync(m.path, `${JSON.stringify(m.data, null, 2)}\n`, "utf8");
    console.log(`Updated ${m.name} -> ${targetVersion}`);
  }
}

const releaseVersion = targetVersion ?? manifests[0].data.version;

run("pnpm", ["build"]);
run("pnpm", ["typecheck"]);
run("pnpm", ["lint"]);
if (!values["skip-tests"]) {
  run("pnpm", ["test"]);
}
run("pnpm", ["-r", ...PUBLISH_FILTER_ARGS, "publish", "--dry-run", "--no-git-checks"]);

if (targetVersion !== undefined && values.commit) {
  run("git", ["add", ...manifests.map((m) => resolve(m.dir, "package.json"))]);
  run("git", ["commit", "-m", `Release v${targetVersion}`]);
  if (values.tag) {
    run("git", ["tag", "-a", `v${targetVersion}`, "-m", `pgcanon v${targetVersion}`]);
  }
}

console.log(`\nRelease v${releaseVersion} verification passed!`);
console.log("Next manual step (after `npm login` and claiming @pgcanon + pgcanon):");
console.log(
  `  pnpm -r ${PUBLISH_FILTER_ARGS.join(" ")} publish`,
);
