/**
 * Core invariant: Every database test runs against real PostgreSQL 18+
 * (`server_version_num >= 180000`). Uses `PGCANON_TEST_ADMIN_URL` when set,
 * otherwise starts an isolated ephemeral local PG 18 cluster cleanly stopped on teardown.
 */

import { execFile as execFileCallback } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { createPgDriver } from "../driver.js";
import { PgCanonInvariantError } from "../errors.js";

const execFile = promisify(execFileCallback);

const MIN_PG_VERSION_NUM = 180_000;

export interface PgClusterHandle {
  readonly adminUrl: string;
  readonly serverVersion: string;
  readonly serverVersionNum: number;
  readonly managed: boolean;
  readonly dataDir?: string;
  stop(): Promise<void>;
}

export interface ConnectionUrlOverride {
  readonly database?: string;
  readonly user?: string;
  readonly password?: string;
}

export function buildConnectionUrl(baseUrl: string, override: ConnectionUrlOverride): string {
  const url = new URL(baseUrl);
  if (override.database !== undefined) {
    url.pathname = `/${encodeURIComponent(override.database)}`;
  }
  if (override.user !== undefined) {
    url.username = encodeURIComponent(override.user);
  }
  if (override.password !== undefined) {
    url.password = encodeURIComponent(override.password);
  }
  return url.toString();
}

function findPg18BinDir(): string {
  const candidates = [
    process.env["PGCANON_PG18_BIN"],
    "/opt/homebrew/opt/postgresql@18/bin",
    "/usr/local/opt/postgresql@18/bin",
    "/usr/lib/postgresql/18/bin",
    "",
  ].filter((value): value is string => value !== undefined);

  for (const dir of candidates) {
    if (dir === "") {
      return "";
    }
    if (existsSync(join(dir, "initdb")) && existsSync(join(dir, "pg_ctl"))) {
      return dir;
    }
  }
  return "";
}

function pgBin(binDir: string, tool: string): string {
  return binDir === "" ? tool : join(binDir, tool);
}

async function reserveEphemeralPort(): Promise<number> {
  return await new Promise<number>((resolve, reject) => {
    const server = createServer();
    server.unref();
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      if (address === null || typeof address === "string") {
        server.close();
        reject(new Error("Failed to reserve ephemeral loopback TCP port"));
        return;
      }
      const { port } = address;
      server.close((err) => {
        if (err) {
          reject(err);
        } else {
          resolve(port);
        }
      });
    });
  });
}

async function verifyPg18Server(
  adminUrl: string,
): Promise<{ readonly serverVersion: string; readonly serverVersionNum: number }> {
  const driver = createPgDriver({ connectionString: adminUrl, max: 1 });
  try {
    const result = await driver.query<{
      readonly server_version: string;
      readonly server_version_num: string;
    }>(
      "SELECT current_setting('server_version') AS server_version, current_setting('server_version_num') AS server_version_num",
    );
    const row = result.rows[0];
    if (row === undefined) {
      throw new PgCanonInvariantError("PGCANON_PG_PROBE", "Failed to query server_version");
    }
    const serverVersionNum = Number.parseInt(row.server_version_num, 10);
    if (!Number.isFinite(serverVersionNum) || serverVersionNum < MIN_PG_VERSION_NUM) {
      throw new PgCanonInvariantError(
        "PGCANON_PG_VERSION",
        `pgcanon requires PostgreSQL 18+ (>= ${MIN_PG_VERSION_NUM}), got ${row.server_version} (${row.server_version_num})`,
        {
          remediation:
            "Install PostgreSQL 18+ or point PGCANON_TEST_ADMIN_URL at a PostgreSQL 18+ cluster.",
        },
      );
    }
    return {
      serverVersion: row.server_version,
      serverVersionNum,
    };
  } finally {
    await driver.close();
  }
}

export async function ensurePg18Cluster(): Promise<PgClusterHandle> {
  const externalUrl = process.env["PGCANON_TEST_ADMIN_URL"];
  if (externalUrl !== undefined && externalUrl.trim() !== "") {
    const info = await verifyPg18Server(externalUrl);
    return {
      adminUrl: externalUrl,
      serverVersion: info.serverVersion,
      serverVersionNum: info.serverVersionNum,
      managed: false,
      async stop(): Promise<void> {
        // Externally managed cluster; never shut down.
      },
    };
  }

  const binDir = findPg18BinDir();
  const dataDir = await mkdtemp(join(tmpdir(), "pgcanon-pg18-"));
  const logFile = join(dataDir, "postgres.log");
  const port = await reserveEphemeralPort();

  try {
    await execFile(pgBin(binDir, "initdb"), [
      "-D",
      dataDir,
      "-U",
      "postgres",
      "--auth=trust",
      "--encoding=UTF8",
      "--locale=C",
      "--no-instructions",
    ]);

    const confOverrides = [
      "",
      "# pgcanon ephemeral PG 18 test cluster",
      "listen_addresses = '127.0.0.1'",
      `port = ${port}`,
      `unix_socket_directories = '${dataDir.replaceAll("'", "''")}'`,
      "max_connections = 200",
      "shared_buffers = '128MB'",
      "fsync = off",
      "synchronous_commit = off",
      "full_page_writes = off",
      "log_min_messages = warning",
      "",
    ].join("\n");

    await writeFile(join(dataDir, "postgresql.auto.conf"), confOverrides, "utf8");

    await execFile(pgBin(binDir, "pg_ctl"), ["-D", dataDir, "-l", logFile, "-w", "start"]);

    const adminUrl = `postgres://postgres@127.0.0.1:${port}/postgres`;
    const info = await verifyPg18Server(adminUrl);

    let stopped = false;
    return {
      adminUrl,
      serverVersion: info.serverVersion,
      serverVersionNum: info.serverVersionNum,
      managed: true,
      dataDir,
      async stop(): Promise<void> {
        if (stopped) {
          return;
        }
        stopped = true;
        try {
          await execFile(pgBin(binDir, "pg_ctl"), ["-D", dataDir, "-m", "immediate", "-w", "stop"]);
        } catch {
          // Best-effort shutdown if already exited.
        }
        await rm(dataDir, { recursive: true, force: true });
      },
    };
  } catch (error) {
    await rm(dataDir, { recursive: true, force: true }).catch(() => {});
    throw new PgCanonInvariantError(
      "PGCANON_PG18_BOOT",
      `Failed to boot ephemeral PostgreSQL 18 cluster: ${error instanceof Error ? error.message : String(error)}`,
      {
        cause: error,
        remediation:
          "Ensure PostgreSQL 18 initdb/pg_ctl are on PATH or set PGCANON_PG18_BIN / PGCANON_TEST_ADMIN_URL.",
      },
    );
  }
}
