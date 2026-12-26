/**
 * Runs the published-package compatibility suite against real PostgreSQL servers
 * of several majors at once, one disposable container per major:
 *
 *   pnpm test:compat            # 15, 16, 17, 19 (`pnpm test` covers 18)
 *   pnpm test:compat 15 17      # selected majors
 *   pnpm test:compat --dry-run  # print resolved bucket envs and expected file lists
 *
 * Uses the official `postgres:<major>-alpine` images (Docker or Podman).
 */

import { execFile, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { availableParallelism, tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const SCRIPT_PATH = fileURLToPath(import.meta.url);
const REPO_ROOT = resolve(dirname(SCRIPT_PATH), "..");
const run = promisify(execFile);
const docker = async (...args) => (await run("docker", args, { timeout: 60_000 })).stdout.trim();

export function readCompatManifestBuckets(configPath = join(REPO_ROOT, "vitest.compat.config.ts")) {
  const source = readFileSync(configPath, "utf8");
  const parseArrayBucket = (name) => {
    const match = new RegExp(`\\b${name}:\\s*\\[([\\s\\S]*?)\\]`).exec(source);
    if (match === null) {
      throw new Error(`Could not find "${name}" bucket in ${configPath}`);
    }
    const items = [...match[1].matchAll(/"([^"]+)"/g)].map((m) => m[1]);
    if (items.length === 0) {
      throw new Error(`Bucket "${name}" in ${configPath} is empty`);
    }
    return items;
  };
  return {
    pristine: parseArrayBucket("pristine"),
    suite: parseArrayBucket("suite"),
  };
}

export function buildCompatChildEnv(baseEnv, serverUrl, bucket, overrides = {}) {
  const env = { ...baseEnv, ...overrides, PGCANON_TEST_ADMIN_URL: serverUrl };
  delete env.PGCANON_TEST_PRISTINE;
  delete env.VITEST_MAX_WORKERS;
  if (bucket === "pristine") {
    env.PGCANON_TEST_PRISTINE = "1";
    env.VITEST_MAX_WORKERS = "1";
  } else if (bucket !== "suite") {
    throw new Error(`Unknown compat bucket: ${String(bucket)}`);
  }
  return env;
}

export function verifyCompatBucketReport(bucket, report, expectedFiles, repoRoot = REPO_ROOT) {
  const rawResults = Array.isArray(report?.testResults) ? report.testResults : [];
  const executedFiles = rawResults
    .map((entry) => (typeof entry?.name === "string" ? relative(repoRoot, entry.name).replaceAll("\\", "/") : ""))
    .filter((p) => p.length > 0);
  const executedSet = new Set(executedFiles);
  const missing = expectedFiles.filter((file) => !executedSet.has(file));
  if (executedFiles.length < expectedFiles.length || missing.length > 0) {
    throw new Error(
      `Compat bucket "${bucket}" executed ${executedFiles.length} test file(s), expected ${expectedFiles.length}` +
        (missing.length > 0 ? ` (missing: ${missing.join(", ")})` : ""),
    );
  }
  return executedFiles.length;
}

export function parseCliArgs(argv) {
  let dryRun = false;
  const majors = [];
  for (const arg of argv) {
    if (arg === "--") continue;
    if (arg === "--dry-run") {
      dryRun = true;
      continue;
    }
    majors.push(arg);
  }
  if (majors.length === 0) majors.push("15", "16", "17", "19");
  return { dryRun, majors };
}

async function startServer(servers, major) {
  const image = `postgres:${major}-alpine`;
  // A first download may take minutes, so it is the one step without a time limit.
  await docker("image", "inspect", image).catch(() => run("docker", ["pull", "-q", image]));
  const name = `pgcanon-compat-${major}-${process.pid}`;
  const password = randomBytes(12).toString("hex");
  servers.push({ major, name });
  // biome-ignore format: one flag per concept
  await docker(
    "run", "-d", "--rm", "--name", name,
    "-e", `POSTGRES_PASSWORD=${password}`, "-e", "PGDATA=/pgdata", "--tmpfs", "/pgdata",
    "-p", "127.0.0.1::5432", image,
    "-c", "max_connections=300", "-c", "fsync=off", "-c", "full_page_writes=off",
  );
  const port = (await docker("port", name, "5432/tcp")).split(":").at(-1);
  return { major, url: `postgres://postgres:${password}@127.0.0.1:${port}/postgres` };
}

async function waitUntilReady(pg, { major, url }) {
  // Connect from the host: a check inside the container can pass before the port forward works.
  const deadline = Date.now() + 60_000;
  for (;;) {
    const client = new pg.Client({ connectionString: url, connectionTimeoutMillis: 5_000 });
    client.on("error", () => {});
    try {
      await client.connect();
      await client.query("SELECT 1");
      return;
    } catch (error) {
      if (Date.now() > deadline) {
        throw new Error(`PostgreSQL ${major} did not accept connections within 60 seconds`, {
          cause: error,
        });
      }
      await sleep(500);
    } finally {
      await client.end().catch(() => {});
    }
  }
}

function runVitest(bucket, label, server, args, envOverrides, expectedFiles) {
  const reportDir = mkdtempSync(join(tmpdir(), `pgcanon-compat-${bucket}-`));
  const reportPath = join(reportDir, "report.json");
  const childEnv = buildCompatChildEnv(process.env, server.url, bucket, envOverrides);
  return new Promise((resolveRun) => {
    const child = spawn(
      "pnpm",
      [
        "exec",
        "vitest",
        "run",
        "--config",
        "vitest.compat.config.ts",
        "--reporter=default",
        "--reporter=json",
        `--outputFile.json=${reportPath}`,
        ...args,
      ],
      { env: childEnv },
    );
    let output = "";
    child.stdout.on("data", (chunk) => (output += chunk));
    child.stderr.on("data", (chunk) => (output += chunk));
    child.on("close", (code) => {
      let ok = code === 0;
      let countNote = "";
      try {
        if (ok) {
          const parsed = JSON.parse(readFileSync(reportPath, "utf8"));
          const count = verifyCompatBucketReport(bucket, parsed, expectedFiles);
          countNote = ` (${count}/${expectedFiles.length} files)`;
        }
      } catch (error) {
        ok = false;
        countNote = ` (COUNT CHECK FAILED: ${error instanceof Error ? error.message : String(error)})`;
      } finally {
        rmSync(reportDir, { recursive: true, force: true });
      }
      console.log(
        `\n===== PostgreSQL ${server.major} ${label}: ${ok ? "passed" : "FAILED"}${countNote} =====`,
      );
      console.log(output.trim());
      resolveRun(ok);
    });
  });
}

async function runSuite(majors, buckets, server, other) {
  const maxWorkers = Math.max(1, Math.floor(availableParallelism() / majors.length));
  // Roles are cluster-wide, so tests that create or grant the kernel roles run first, on the
  // untouched server, one file at a time. Only the variable limits that everywhere: where it is
  // already set, it overrides both the Vitest config and `--maxWorkers`.
  const pristine = await runVitest("pristine", "(untouched server)", server, [], {}, buckets.pristine);
  const suite = await runVitest(
    "suite",
    "(suite)",
    server,
    [`--maxWorkers=${maxWorkers}`],
    other !== undefined ? { PGCANON_COMPAT_OTHER_MAJOR_URL: other.url } : {},
    buckets.suite,
  );
  return pristine && suite;
}

async function main() {
  const { dryRun, majors } = parseCliArgs(process.argv.slice(2));
  if (majors.some((m) => !/^\d{2}$/.test(m))) {
    console.error("Usage: pnpm test:compat [--dry-run] [major ...]   e.g. pnpm test:compat 15 17");
    process.exit(2);
  }
  const buckets = readCompatManifestBuckets();
  if (dryRun) {
    const placeholderUrl = "postgres://postgres:dry-run@127.0.0.1:5432/postgres";
    const pristineEnv = buildCompatChildEnv(process.env, placeholderUrl, "pristine");
    const suiteEnv = buildCompatChildEnv(process.env, placeholderUrl, "suite");
    console.log(
      JSON.stringify(
        {
          majors,
          pristine: {
            expectedFiles: buckets.pristine,
            PGCANON_TEST_PRISTINE: pristineEnv.PGCANON_TEST_PRISTINE ?? null,
            VITEST_MAX_WORKERS: pristineEnv.VITEST_MAX_WORKERS ?? null,
          },
          suite: {
            expectedFiles: buckets.suite,
            PGCANON_TEST_PRISTINE: suiteEnv.PGCANON_TEST_PRISTINE ?? null,
            VITEST_MAX_WORKERS: suiteEnv.VITEST_MAX_WORKERS ?? null,
          },
        },
        null,
        2,
      ),
    );
    process.exit(0);
  }

  const pg = createRequire(new URL("../packages/core/package.json", import.meta.url))("pg");
  const servers = [];
  async function stopServers() {
    await Promise.allSettled(servers.map((s) => docker("rm", "-f", s.name)));
  }
  for (const signal of ["SIGINT", "SIGTERM"]) {
    process.once(signal, () => void stopServers().finally(() => process.exit(130)));
  }

  let ok = false;
  try {
    // One at a time: Podman can hang when several containers start at once.
    const started = [];
    for (const major of majors) started.push(await startServer(servers, major));
    await Promise.all(started.map((s) => waitUntilReady(pg, s)));
    const results = await Promise.all(
      started.map((server, i) =>
        runSuite(majors, buckets, server, started.length > 1 ? started[(i + 1) % started.length] : undefined),
      ),
    );
    ok = results.every(Boolean);
  } finally {
    await stopServers();
  }
  process.exit(ok ? 0 : 1);
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === SCRIPT_PATH) {
  await main();
}
