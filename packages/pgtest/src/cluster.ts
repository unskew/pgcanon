/**
 * Core invariant: Every database test runs against real PostgreSQL 15+
 * on a supported major. Uses `PGCANON_TEST_ADMIN_URL` when set,
 * otherwise starts an isolated ephemeral local cluster cleanly stopped on teardown.
 */

import { execFile as execFileCallback, execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import {
  accessSync,
  existsSync,
  constants as fsConstants,
  readdirSync,
  rmSync,
  statSync,
} from "node:fs";
import { mkdtemp, readFile, rm, unlink, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { createPgDriver, PgCanonInvariantError } from "@pgcanon/core";
import {
  MIN_SUPPORTED_PG_MAJOR,
  resolvePgCapabilities,
  rewritePgConnectionString,
} from "@pgcanon/core/internal";

const execFile = promisify(execFileCallback);

/**
 * macOS aborts the postmaster ("became multithreaded during startup") when no locale
 * is set, as in GUI-launched editors and some CI shells. The cluster itself is
 * created with `--locale=C`, so run its server under the same locale everywhere.
 */
function serverProcessEnv(): NodeJS.ProcessEnv {
  return { ...process.env, LC_ALL: "C" };
}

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
  return rewritePgConnectionString(baseUrl, override);
}

function discoverInstalledPgBinDirs(): readonly string[] {
  const dirs: { readonly major: number; readonly dir: string }[] = [];
  const scanParent = (parentDir: string, prefix: string, suffix: string): void => {
    if (!existsSync(parentDir)) return;
    try {
      for (const entry of readdirSync(parentDir)) {
        if (!entry.startsWith(prefix)) continue;
        const verStr = entry.slice(prefix.length);
        const major = Number.parseInt(verStr, 10);
        if (Number.isInteger(major) && major >= MIN_SUPPORTED_PG_MAJOR) {
          dirs.push({ major, dir: join(parentDir, entry, suffix) });
        }
      }
    } catch {
      // Ignore unreadable system directories.
    }
  };
  scanParent("/opt/homebrew/opt", "postgresql@", "bin");
  scanParent("/usr/local/opt", "postgresql@", "bin");
  scanParent("/usr/lib/postgresql", "", "bin");
  dirs.sort((a, b) => b.major - a.major);
  return dirs.map((d) => d.dir);
}

function isExecutableFile(filePath: string): boolean {
  try {
    if (!statSync(filePath).isFile()) return false;
    accessSync(filePath, fsConstants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function findPgBinDir(): string {
  const explicitBin = process.env["PGCANON_PG_BIN"];
  if (explicitBin !== undefined && explicitBin.trim() !== "") {
    const trimmed = explicitBin.trim();
    if (!isExecutableFile(join(trimmed, "initdb")) || !isExecutableFile(join(trimmed, "pg_ctl"))) {
      throw new PgCanonInvariantError(
        "PGCANON_PG_BIN_INVALID",
        `PGCANON_PG_BIN=${JSON.stringify(trimmed)} does not contain executable "initdb" and "pg_ctl" files`,
        {
          remediation:
            "Point PGCANON_PG_BIN to a PostgreSQL 15+ bin directory (containing executable initdb and pg_ctl binaries), or unset it to auto-discover installed binaries.",
        },
      );
    }
    return trimmed;
  }

  for (const dir of discoverInstalledPgBinDirs()) {
    if (isExecutableFile(join(dir, "initdb")) && isExecutableFile(join(dir, "pg_ctl"))) {
      return dir;
    }
  }
  return "";
}

function pgBin(binDir: string, tool: string): string {
  return binDir === "" ? tool : join(binDir, tool);
}

export async function reserveLoopbackPort(): Promise<number> {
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

export async function verifyPgServer(
  adminUrl: string,
): Promise<{ readonly serverVersion: string; readonly serverVersionNum: number }> {
  const driver = createPgDriver({ connectionString: adminUrl, max: 1 });
  try {
    const result = await driver.query<{
      readonly server_version: string;
      readonly server_version_num: string;
    }>(
      "SELECT pg_catalog.current_setting('server_version') AS server_version, pg_catalog.current_setting('server_version_num') AS server_version_num",
    );
    const row = result.rows[0];
    const caps = resolvePgCapabilities(Number(row?.server_version_num), row?.server_version);
    return {
      serverVersion: row?.server_version ?? String(caps.versionNum),
      serverVersionNum: caps.versionNum,
    };
  } finally {
    await driver.close();
  }
}

export async function ensurePgCluster(): Promise<PgClusterHandle> {
  const externalUrl = process.env["PGCANON_TEST_ADMIN_URL"];
  if (externalUrl !== undefined && externalUrl.trim() !== "") {
    const info = await verifyPgServer(externalUrl);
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

  const binDir = findPgBinDir();

  // Fail fast before initializing or starting a postmaster if initdb is unsupported.
  try {
    const { stdout } = await execFile(pgBin(binDir, "initdb"), ["--version"]);
    const verMatch = /(\d+)(?:\.\d+)?/.exec(stdout);
    const major = verMatch?.[1] !== undefined ? Number.parseInt(verMatch[1], 10) : Number.NaN;
    if (Number.isInteger(major) && major < MIN_SUPPORTED_PG_MAJOR) {
      throw new PgCanonInvariantError(
        "PGCANON_PG_VERSION",
        `pgcanon requires PostgreSQL ${MIN_SUPPORTED_PG_MAJOR}+, but initdb reports "${stdout.trim()}"`,
        {
          remediation:
            "Install PostgreSQL 15+ or set PGCANON_PG_BIN / PGCANON_TEST_ADMIN_URL to a PostgreSQL 15+ cluster.",
        },
      );
    }
  } catch (error) {
    if (error instanceof PgCanonInvariantError) {
      throw error;
    }
    // Let initdb execution below produce the standard PGCANON_PG_BOOT diagnostic if binary is missing.
  }

  const port = await reserveLoopbackPort();
  const rootDir = await mkdtemp(join(tmpdir(), "pgcanon-pg-"));
  const dataDir = join(rootDir, "data");
  const logFile = join(rootDir, "postgres.log");
  const pwFile = join(rootDir, ".initdb.pw");
  const adminPassword = randomBytes(24).toString("hex");
  let startAttempted = false;

  const ensureServerStopped = async (): Promise<void> => {
    try {
      await execFile(pgBin(binDir, "pg_ctl"), ["-D", dataDir, "-m", "immediate", "-w", "stop"]);
      return;
    } catch (stopErr) {
      // pg_ctl status exits with code 3 when no postmaster is running (already stopped).
      try {
        await execFile(pgBin(binDir, "pg_ctl"), ["-D", dataDir, "status"]);
      } catch (statusErr) {
        const exitCode = (statusErr as { readonly code?: unknown }).code;
        if (exitCode === 3) {
          return;
        }
      }
      throw stopErr;
    }
  };

  try {
    await writeFile(pwFile, `${adminPassword}\n`, { encoding: "utf8", mode: 0o600 });
    try {
      await execFile(
        pgBin(binDir, "initdb"),
        [
          "-D",
          dataDir,
          "-U",
          "postgres",
          "--auth=scram-sha-256",
          `--pwfile=${pwFile}`,
          "--encoding=UTF8",
          "--locale=C",
          "--no-instructions",
        ],
        { env: serverProcessEnv() },
      );
    } finally {
      await unlink(pwFile).catch(() => {});
    }

    const confOverrides = [
      "",
      "# pgcanon ephemeral test cluster",
      "listen_addresses = '127.0.0.1'",
      `port = ${port}`,
      `unix_socket_directories = '${rootDir.replaceAll("'", "''")}'`,
      "max_connections = 200",
      "shared_buffers = '128MB'",
      "fsync = off",
      "synchronous_commit = off",
      "full_page_writes = off",
      "log_min_messages = warning",
      "",
    ].join("\n");

    await writeFile(join(dataDir, "postgresql.auto.conf"), confOverrides, "utf8");

    let stopped = false;
    let inFlightStop: Promise<void> | undefined;
    let emergencyRunning = false;
    const syncStopAndRemove = (): void => {
      if (stopped || emergencyRunning) return;
      emergencyRunning = true;
      let stopConfirmed = !startAttempted;
      try {
        if (startAttempted) {
          try {
            execFileSync(
              pgBin(binDir, "pg_ctl"),
              ["-D", dataDir, "-m", "immediate", "-w", "stop"],
              {
                stdio: "ignore",
                timeout: 5_000,
              },
            );
            stopConfirmed = true;
          } catch {
            // Confirm via pg_ctl status (exit code 3 = no server running) before deleting PGDATA.
            try {
              execFileSync(pgBin(binDir, "pg_ctl"), ["-D", dataDir, "status"], {
                stdio: "ignore",
                timeout: 2_000,
              });
            } catch (statusErr) {
              const status = (statusErr as { readonly status?: unknown }).status;
              if (status === 3) {
                stopConfirmed = true;
              }
            }
          }
        }
        if (stopConfirmed) {
          let removed = false;
          try {
            rmSync(rootDir, { recursive: true, force: true });
            removed = true;
          } catch {
            // Best-effort emergency teardown on process exit; leave `stopped = false`
            // if directory removal failed so a subsequent explicit `stop()` can retry.
          }
          if (removed) {
            stopped = true;
          }
        }
      } finally {
        emergencyRunning = false;
      }
    };
    const onExit = (): void => {
      syncStopAndRemove();
    };
    const onSigInt = (): void => {
      syncStopAndRemove();
      if (process.listenerCount("SIGINT") === 0) {
        process.kill(process.pid, "SIGINT");
      }
    };
    const onSigTerm = (): void => {
      syncStopAndRemove();
      if (process.listenerCount("SIGTERM") === 0) {
        process.kill(process.pid, "SIGTERM");
      }
    };
    const detachExitHooks = (): void => {
      process.off("exit", onExit);
      process.off("SIGINT", onSigInt);
      process.off("SIGTERM", onSigTerm);
    };

    // Register lifecycle cleanup hooks AND mark startup dispatched BEFORE pg_ctl -w start
    // so process termination or signals during pg_ctl start / verifyPgServer cannot
    // strand a background postmaster or temporary PGDATA directory.
    process.once("exit", onExit);
    process.once("SIGINT", onSigInt);
    process.once("SIGTERM", onSigTerm);
    startAttempted = true;
    try {
      await execFile(pgBin(binDir, "pg_ctl"), ["-D", dataDir, "-l", logFile, "-w", "start"], {
        env: serverProcessEnv(),
      });

      const adminUrl = `postgres://postgres:${adminPassword}@127.0.0.1:${port}/postgres`;
      const info = await verifyPgServer(adminUrl);

      return {
        adminUrl,
        serverVersion: info.serverVersion,
        serverVersionNum: info.serverVersionNum,
        managed: true,
        dataDir,
        async stop(): Promise<void> {
          if (stopped) {
            detachExitHooks();
            return;
          }
          if (inFlightStop !== undefined) {
            return inFlightStop;
          }
          inFlightStop = (async () => {
            await ensureServerStopped();
            await rm(rootDir, { recursive: true, force: true });
            stopped = true;
            detachExitHooks();
          })().finally(() => {
            inFlightStop = undefined;
          });
          return inFlightStop;
        },
      };
    } catch (bootError) {
      // Capture a bounded, sanitized log tail BEFORE removing `rootDir` so diagnostic
      // evidence is never destroyed before the caller sees why PostgreSQL failed to start.
      let logTail = "";
      try {
        const rawLog = await readFile(logFile, "utf8");
        const sanitized = rawLog
          .replace(/postgres(?:ql)?:\/\/[^\s'"]+/gi, "postgres://[redacted]")
          .replace(/(password\s*=\s*)[^\s'"]+/gi, "$1[redacted]")
          .trim();
        if (sanitized.length > 0) {
          const maxChars = 2_048;
          logTail =
            sanitized.length > maxChars
              ? `...\n${sanitized.slice(sanitized.length - maxChars)}`
              : sanitized;
        }
      } catch {
        // Ignore ENOENT/unreadable log when pg_ctl failed before creating the log file.
      }

      // Stop and remove cleanly here; detach exit hooks only after both stop and rm succeed.
      const cleanupErrors: string[] = [];
      let stopSucceeded = false;
      try {
        await ensureServerStopped();
        stopSucceeded = true;
      } catch (stopErr) {
        cleanupErrors.push(
          `pg_ctl stop failed: ${stopErr instanceof Error ? stopErr.message : String(stopErr)}`,
        );
      }
      if (stopSucceeded) {
        try {
          await rm(rootDir, { recursive: true, force: true });
          stopped = true;
          detachExitHooks();
        } catch (rmErr) {
          cleanupErrors.push(
            `rm rootDir failed: ${rmErr instanceof Error ? rmErr.message : String(rmErr)}`,
          );
        }
      }
      const cleanupNote =
        cleanupErrors.length > 0 ? ` (cleanup issues: ${cleanupErrors.join("; ")})` : "";
      const logSection =
        logTail.length > 0 ? `\n--- PostgreSQL startup log tail ---\n${logTail}` : "";
      throw new PgCanonInvariantError(
        "PGCANON_PG_BOOT",
        `Failed to boot ephemeral PostgreSQL cluster: ${bootError instanceof Error ? bootError.message : String(bootError)}${cleanupNote}${logSection}`,
        {
          cause: bootError,
          remediation:
            "Review the attached PostgreSQL startup log tail or set PGCANON_TEST_ADMIN_URL to an existing PostgreSQL 15+ cluster.",
        },
      );
    }
  } catch (error) {
    if (error instanceof PgCanonInvariantError && error.code === "PGCANON_PG_BOOT") {
      throw error;
    }
    const cleanupErrors: string[] = [];
    let stopSucceeded = !startAttempted;
    if (startAttempted) {
      try {
        await ensureServerStopped();
        stopSucceeded = true;
      } catch (stopErr) {
        cleanupErrors.push(
          `pg_ctl stop failed: ${stopErr instanceof Error ? stopErr.message : String(stopErr)}`,
        );
      }
    }
    if (stopSucceeded) {
      try {
        await rm(rootDir, { recursive: true, force: true });
      } catch (rmErr) {
        cleanupErrors.push(
          `rm rootDir failed: ${rmErr instanceof Error ? rmErr.message : String(rmErr)}`,
        );
      }
    }
    const cleanupNote =
      cleanupErrors.length > 0 ? ` (cleanup issues: ${cleanupErrors.join("; ")})` : "";
    throw new PgCanonInvariantError(
      "PGCANON_PG_BOOT",
      `Failed to boot ephemeral PostgreSQL cluster: ${error instanceof Error ? error.message : String(error)}${cleanupNote}`,
      {
        cause: error,
        remediation:
          "Ensure PostgreSQL initdb/pg_ctl are on PATH or set PGCANON_PG_BIN / PGCANON_TEST_ADMIN_URL.",
      },
    );
  }
}

/**
 * Boots (or connects to) a PostgreSQL 15+ cluster, runs `fn`, and guarantees
 * `cluster.stop()` runs in `finally` without masking a primary failure from `fn`.
 */
export async function withPgCluster<T>(fn: (cluster: PgClusterHandle) => Promise<T>): Promise<T> {
  const cluster = await ensurePgCluster();
  let primaryError: unknown;
  let hasPrimaryError = false;
  try {
    return await fn(cluster);
  } catch (err) {
    primaryError = err;
    hasPrimaryError = true;
    throw err;
  } finally {
    if (hasPrimaryError) {
      await cluster.stop().catch(() => {});
    } else {
      await cluster.stop();
    }
    void primaryError;
  }
}
