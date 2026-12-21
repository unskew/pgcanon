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
import { availableParallelism } from "node:os";
import { setTimeout as sleep } from "node:timers/promises";
import { promisify } from "node:util";

const run = promisify(execFile);
const docker = async (...args) => (await run("docker", args)).stdout.trim();

const majors = process.argv.slice(2).filter((a) => a !== "--");
if (majors.length === 0) majors.push("15", "16", "17", "19");
if (majors.some((m) => !/^\d{2}$/.test(m))) {
  console.error("Usage: pnpm test:compat [major ...]   e.g. pnpm test:compat 15 17");
  process.exit(2);
}

const servers = [];

async function startServer(major) {
  const name = `pgcanon-compat-${major}-${process.pid}`;
  const password = randomBytes(12).toString("hex");
  servers.push({ major, name });
  // biome-ignore format: one flag per concept
  await docker(
    "run", "-d", "--rm", "--name", name,
    "-e", `POSTGRES_PASSWORD=${password}`, "-e", "PGDATA=/pgdata", "--tmpfs", "/pgdata",
    "-p", "127.0.0.1::5432", `postgres:${major}-alpine`,
    "-c", "max_connections=300", "-c", "fsync=off", "-c", "full_page_writes=off",
  );
  const port = (await docker("port", name, "5432/tcp")).split(":").at(-1);
  // The image's init phase listens on the socket only, so probing TCP waits for the real server.
  for (let attempt = 0; ; attempt++) {
    try {
      await docker("exec", name, "pg_isready", "-q", "-h", "127.0.0.1");
      break;
    } catch (error) {
      if (attempt >= 120) throw error;
      await sleep(500);
    }
  }
  return { major, url: `postgres://postgres:${password}@127.0.0.1:${port}/postgres` };
}

function runSuite(server, other) {
  const maxWorkers = Math.max(1, Math.floor(availableParallelism() / majors.length));
  return new Promise((resolve) => {
    const child = spawn(
      "pnpm",
      ["exec", "vitest", "run", "--config", "vitest.compat.config.ts", `--maxWorkers=${maxWorkers}`],
      {
        env: {
          ...process.env,
          PGCANON_TEST_ADMIN_URL: server.url,
          ...(other !== undefined ? { PGCANON_COMPAT_OTHER_MAJOR_URL: other.url } : {}),
        },
      },
    );
    let output = "";
    child.stdout.on("data", (chunk) => (output += chunk));
    child.stderr.on("data", (chunk) => (output += chunk));
    child.on("close", (code) => {
      console.log(`\n===== PostgreSQL ${server.major}: ${code === 0 ? "passed" : "FAILED"} =====`);
      console.log(output.trim());
      resolve(code === 0);
    });
  });
}

async function stopServers() {
  await Promise.allSettled(servers.map((s) => docker("rm", "-f", s.name)));
}
for (const signal of ["SIGINT", "SIGTERM"]) {
  process.once(signal, () => void stopServers().finally(() => process.exit(130)));
}

let ok = false;
try {
  const started = await Promise.all(majors.map(startServer));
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
