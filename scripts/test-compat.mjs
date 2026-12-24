/**
 * Runs the published-package compatibility suite against real PostgreSQL servers
 * of several majors at once, one disposable container per major:
 *
 *   pnpm test:compat            # 15, 16, 17, 19 (`pnpm test` covers 18)
 *   pnpm test:compat 15 17      # selected majors
 *
 * Uses the official `postgres:<major>-alpine` images (Docker or Podman).
 */

import { execFile, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { createRequire } from "node:module";
import { availableParallelism } from "node:os";
import { setTimeout as sleep } from "node:timers/promises";
import { promisify } from "node:util";

const pg = createRequire(new URL("../packages/core/package.json", import.meta.url))("pg");
const run = promisify(execFile);
const docker = async (...args) => (await run("docker", args, { timeout: 60_000 })).stdout.trim();

const majors = process.argv.slice(2).filter((a) => a !== "--");
if (majors.length === 0) majors.push("15", "16", "17", "19");
if (majors.some((m) => !/^\d{2}$/.test(m))) {
  console.error("Usage: pnpm test:compat [major ...]   e.g. pnpm test:compat 15 17");
  process.exit(2);
}

const servers = [];

async function startServer(major) {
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

async function waitUntilReady({ major, url }) {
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

function runVitest(label, server, args, env) {
  return new Promise((resolve) => {
    const child = spawn(
      "pnpm",
      ["exec", "vitest", "run", "--config", "vitest.compat.config.ts", ...args],
      { env: { ...process.env, PGCANON_TEST_ADMIN_URL: server.url, ...env } },
    );
    let output = "";
    child.stdout.on("data", (chunk) => (output += chunk));
    child.stderr.on("data", (chunk) => (output += chunk));
    child.on("close", (code) => {
      console.log(`\n===== PostgreSQL ${server.major} ${label}: ${code === 0 ? "passed" : "FAILED"} =====`);
      console.log(output.trim());
      resolve(code === 0);
    });
  });
}

async function runSuite(server, other) {
  const maxWorkers = Math.max(1, Math.floor(availableParallelism() / majors.length));
  // Roles are cluster-wide, so tests that create or grant the kernel roles run first, on the
  // untouched server, one file at a time. Only the variable limits that everywhere: where it is
  // already set, it overrides both the Vitest config and `--maxWorkers`.
  const pristine = await runVitest("(untouched server)", server, [], {
    PGCANON_TEST_PRISTINE: "1",
    VITEST_MAX_WORKERS: "1",
  });
  const suite = await runVitest(
    "(suite)",
    server,
    [`--maxWorkers=${maxWorkers}`],
    other !== undefined ? { PGCANON_COMPAT_OTHER_MAJOR_URL: other.url } : {},
  );
  return pristine && suite;
}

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
  for (const major of majors) started.push(await startServer(major));
  await Promise.all(started.map(waitUntilReady));
  const results = await Promise.all(
    started.map((server, i) =>
      runSuite(server, started.length > 1 ? started[(i + 1) % started.length] : undefined),
    ),
  );
  ok = results.every(Boolean);
} finally {
  await stopServers();
}
process.exit(ok ? 0 : 1);
