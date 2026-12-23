/**
 * Core invariant: Runs a real transaction-mode PgBouncer instance (`pool_mode = transaction`)
 * against an isolated cloned test database on an ephemeral loopback port,
 * ensuring GUC non-leakage and FATAL timeout surfacing are verified end-to-end.
 */

import { type ChildProcess, spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createPgDriver, PgCanonInvariantError, type PgLeasedConnection } from "@pgcanon/core";
import { rewritePgConnectionString, safeReleaseConnection } from "@pgcanon/core/internal";

export interface PgBouncerUserEntry {
  readonly username: string;
  readonly password: string;
}

export interface StartPgBouncerOptions {
  readonly targetHost: string;
  readonly targetPort: number;
  readonly database: string;
  readonly users: readonly PgBouncerUserEntry[];
  readonly defaultPoolSize?: number;
  /**
   * PgBouncer's `server_login_retry` in seconds (PgBouncer's default is 15). After a server
   * connection fails during login, PgBouncer waits this long before connecting again, so
   * tests that cut server connections set it to `0`.
   */
  readonly serverLoginRetrySeconds?: number;
  /**
   * Users (from `users`) allowed on PgBouncer's admin console, the virtual `pgbouncer`
   * database reached through `adminUrlFor`, for commands such as `KILL db` and `RESUME db`.
   */
  readonly adminUsers?: readonly string[];
}

export interface PgBouncerHandle {
  readonly host: string;
  readonly port: number;
  readonly database: string;
  urlFor(role: string, password: string): string;
  /** URL of PgBouncer's admin console (database `pgbouncer`) for an entry of `adminUsers`. */
  adminUrlFor(role: string, password: string): string;
  stop(): Promise<void>;
}

export function findPgBouncerBinary(): string | undefined {
  const candidates = [
    process.env["PGCANON_PGBOUNCER_BIN"],
    "/opt/homebrew/opt/pgbouncer/bin/pgbouncer",
    "/opt/homebrew/bin/pgbouncer",
    "/usr/local/bin/pgbouncer",
    "/usr/sbin/pgbouncer",
    "/usr/bin/pgbouncer",
  ].filter((v): v is string => v !== undefined && v !== "");

  for (const bin of candidates) {
    if (existsSync(bin)) {
      return bin;
    }
  }
  return undefined;
}

async function reserveLoopbackPort(): Promise<number> {
  return await new Promise<number>((resolve, reject) => {
    const server = createServer();
    server.unref();
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (addr === null || typeof addr === "string") {
        server.close();
        reject(new Error("Failed to reserve ephemeral port for PgBouncer"));
        return;
      }
      const { port } = addr;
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

const INI_SAFE_TOKEN_RE = /^[A-Za-z0-9._:/-]+$/;
const CONTROL_CHAR_RE = /[\r\n\0]/;

function assertIniToken(value: string, label: string): string {
  if (value.length === 0 || !INI_SAFE_TOKEN_RE.test(value)) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_PGBOUNCER_OPTION",
      `Invalid PgBouncer ${label} value: ${JSON.stringify(value)}`,
    );
  }
  return value;
}

function escapeIniString(value: string, label: string): string {
  if (CONTROL_CHAR_RE.test(value)) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_PGBOUNCER_OPTION",
      `PgBouncer ${label} cannot contain control/newline characters`,
    );
  }
  return value.replaceAll('"', '""');
}

export async function startPgBouncer(options: StartPgBouncerOptions): Promise<PgBouncerHandle> {
  const safeDatabase = assertIniToken(options.database, "database");
  const safeTargetHost = assertIniToken(options.targetHost, "targetHost");
  if (
    !Number.isInteger(options.targetPort) ||
    options.targetPort < 1 ||
    options.targetPort > 65535
  ) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_PGBOUNCER_OPTION",
      `Invalid PgBouncer targetPort: ${String(options.targetPort)}`,
    );
  }
  const userlist = options.users
    .map(
      (u) =>
        `"${escapeIniString(u.username, "username")}" "${escapeIniString(u.password, "password")}"`,
    )
    .join("\n");

  const bin = findPgBouncerBinary();
  if (bin === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_PGBOUNCER_MISSING",
      "PgBouncer binary not found; install pgbouncer or set PGCANON_PGBOUNCER_BIN",
    );
  }

  let workDir: string | undefined;
  let proc: ChildProcess | undefined;
  let spawnError: Error | undefined;
  let stopped = false;
  let inFlightStop: Promise<void> | undefined;
  const getSpawnError = (): Error | undefined => spawnError;
  const throwIfSpawnFailed = (): void => {
    const err = getSpawnError();
    if (err !== undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_PGBOUNCER_SPAWN_FAILED",
        `Failed to spawn PgBouncer (${bin}): ${err.message}`,
        { cause: err },
      );
    }
  };

  const waitForProcessTermination = async (child: ChildProcess): Promise<void> => {
    if (child.exitCode !== null || child.signalCode !== null) {
      return;
    }
    const waitExit = (timeoutMs: number): Promise<boolean> =>
      new Promise<boolean>((resolve) => {
        if (child.exitCode !== null || child.signalCode !== null) {
          resolve(true);
          return;
        }
        const timer = setTimeout(() => {
          child.off("exit", onDone);
          child.off("close", onDone);
          child.off("error", onDone);
          resolve(false);
        }, timeoutMs);
        const onDone = (): void => {
          clearTimeout(timer);
          child.off("exit", onDone);
          child.off("close", onDone);
          child.off("error", onDone);
          resolve(true);
        };
        child.once("exit", onDone);
        child.once("close", onDone);
        child.once("error", onDone);
      });

    try {
      child.kill("SIGTERM");
    } catch {
      // Ignore ESRCH if process already exited between checks.
    }
    if (await waitExit(3_000)) {
      return;
    }
    try {
      child.kill("SIGKILL");
    } catch {
      // Ignore ESRCH if process exited concurrently with timeout.
    }
    if (await waitExit(3_000)) {
      return;
    }
    throw new PgCanonInvariantError(
      "PGCANON_PGBOUNCER_STOP_FAILED",
      `PgBouncer process (pid ${String(child.pid ?? "unknown")}) did not terminate after SIGTERM and SIGKILL`,
    );
  };

  const stop = async (): Promise<void> => {
    if (stopped) {
      return;
    }
    if (inFlightStop !== undefined) {
      return inFlightStop;
    }
    inFlightStop = (async () => {
      const cleanupErrors: unknown[] = [];
      if (proc !== undefined && getSpawnError() === undefined) {
        try {
          await waitForProcessTermination(proc);
        } catch (err) {
          cleanupErrors.push(err);
        }
      }
      if (workDir !== undefined) {
        try {
          await rm(workDir, { recursive: true, force: true });
        } catch (err) {
          cleanupErrors.push(err);
        }
      }
      if (cleanupErrors.length === 1) {
        throw cleanupErrors[0];
      }
      if (cleanupErrors.length > 1) {
        throw new PgCanonInvariantError(
          "PGCANON_PGBOUNCER_STOP_FAILED",
          `PgBouncer teardown encountered ${cleanupErrors.length} failures: ${cleanupErrors.map((e) => (e instanceof Error ? e.message : String(e))).join("; ")}`,
          { cause: new AggregateError(cleanupErrors, "PgBouncer teardown failed") },
        );
      }
      stopped = true;
    })().finally(() => {
      inFlightStop = undefined;
    });
    return inFlightStop;
  };

  try {
    const loginRetry = options.serverLoginRetrySeconds;
    if (loginRetry !== undefined && (!Number.isInteger(loginRetry) || loginRetry < 0)) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_PGBOUNCER_OPTION",
        `serverLoginRetrySeconds must be a non-negative integer, got ${String(loginRetry)}`,
      );
    }
    const adminUsers = (options.adminUsers ?? []).map((name) => {
      if (!options.users.some((u) => u.username === name)) {
        throw new PgCanonInvariantError(
          "PGCANON_INVALID_PGBOUNCER_OPTION",
          `adminUsers entry ${JSON.stringify(name)} is not in users`,
        );
      }
      return assertIniToken(name, "admin user");
    });
    const firstUser = options.users[0];
    if (firstUser === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_PGBOUNCER_NO_USERS",
        "At least one user is required",
      );
    }

    workDir = await mkdtemp(join(tmpdir(), "pgcanon-pgbouncer-"));
    const port = await reserveLoopbackPort();
    const userlistPath = join(workDir, "userlist.txt");
    const iniPath = join(workDir, "pgbouncer.ini");
    const logPath = join(workDir, "pgbouncer.log");

    const ini = [
      "[databases]",
      `${safeDatabase} = host=${safeTargetHost} port=${options.targetPort} dbname=${safeDatabase}`,
      "",
      "[pgbouncer]",
      "listen_addr = 127.0.0.1",
      `listen_port = ${port}`,
      `unix_socket_dir = ${workDir}`,
      "auth_type = plain",
      `auth_file = ${userlistPath}`,
      "pool_mode = transaction",
      `default_pool_size = ${options.defaultPoolSize ?? 4}`,
      ...(options.serverLoginRetrySeconds !== undefined
        ? [`server_login_retry = ${options.serverLoginRetrySeconds}`]
        : []),
      ...(adminUsers.length > 0 ? [`admin_users = ${adminUsers.join(",")}`] : []),
      "max_client_conn = 50",
      "ignore_startup_parameters = extra_float_digits,application_name",
      `logfile = ${logPath}`,
      "pidfile = ",
      "",
    ].join("\n");

    await writeFile(userlistPath, `${userlist}\n`, "utf8");
    await writeFile(iniPath, ini, "utf8");

    proc = spawn(bin, [iniPath], { stdio: "ignore" });
    // Always attach an error listener synchronously so EACCES/ENOENT/ENOEXEC
    // spawn errors never terminate the Node test runner as unhandled EventEmitter errors.
    proc.once("error", (err) => {
      spawnError = err;
    });

    const adminUrlFor = (role: string, password: string): string =>
      rewritePgConnectionString(`postgres://127.0.0.1:${port}/postgres`, {
        user: role,
        password,
        database: "pgbouncer",
      });
    const urlFor = (role: string, password: string): string =>
      rewritePgConnectionString(`postgres://127.0.0.1:${port}/postgres`, {
        user: role,
        password,
        database: options.database,
      });

    // Poll until PgBouncer accepts a real SQL query through transaction pooling,
    // bounding connection establishment, query execution, and cleanup strictly
    // within a single 5-second absolute deadline.
    const deadline = Date.now() + 5_000;
    let ready = false;
    let lastError: unknown;

    while (Date.now() < deadline) {
      throwIfSpawnFailed();
      if (proc.exitCode !== null) {
        throw new PgCanonInvariantError(
          "PGCANON_PGBOUNCER_EXITED",
          `PgBouncer exited prematurely with code ${proc.exitCode}`,
        );
      }
      const remainingMs = deadline - Date.now();
      if (remainingMs <= 0) break;
      const attemptTimeoutMs = Math.min(500, remainingMs);
      const probeDriver = createPgDriver({
        host: "127.0.0.1",
        port,
        user: firstUser.username,
        password: firstUser.password,
        database: options.database,
        max: 1,
        connectionTimeoutMillis: attemptTimeoutMs,
        query_timeout: attemptTimeoutMs,
      });
      let probeConn: PgLeasedConnection | undefined;
      let timedOut = false;
      let deadlineTimer: ReturnType<typeof setTimeout> | undefined;
      try {
        const probePromise = (async () => {
          const conn = await probeDriver.connect();
          if (timedOut) {
            safeReleaseConnection(conn, true);
            return;
          }
          probeConn = conn;
          await conn.query("SELECT 1");
        })();
        probePromise.catch(() => {});
        const timeoutPromise = new Promise<never>((_resolve, reject) => {
          deadlineTimer = setTimeout(() => {
            timedOut = true;
            safeReleaseConnection(probeConn, true);
            probeConn = undefined;
            reject(
              new Error(`PgBouncer readiness probe exceeded remaining ${remainingMs}ms deadline`),
            );
          }, remainingMs);
          deadlineTimer.unref?.();
        });
        await Promise.race([probePromise, timeoutPromise]);
        ready = true;
        break;
      } catch (err) {
        lastError = err;
        timedOut = true;
        safeReleaseConnection(probeConn, true);
        probeConn = undefined;
        throwIfSpawnFailed();
        const sleepMs = Math.min(40, Math.max(0, deadline - Date.now()));
        if (sleepMs > 0) {
          await new Promise<void>((r) => setTimeout(r, sleepMs));
        }
      } finally {
        if (deadlineTimer !== undefined) {
          clearTimeout(deadlineTimer);
        }
        safeReleaseConnection(probeConn, true);
        probeConn = undefined;
        const closeBudgetMs = Math.max(0, deadline - Date.now());
        if (closeBudgetMs > 0) {
          let closeTimer: ReturnType<typeof setTimeout> | undefined;
          await Promise.race([
            probeDriver.close().catch(() => {}),
            new Promise<void>((r) => {
              closeTimer = setTimeout(r, closeBudgetMs);
              closeTimer.unref?.();
            }),
          ]);
          if (closeTimer !== undefined) clearTimeout(closeTimer);
        } else {
          void probeDriver.close().catch(() => {});
        }
      }
    }

    throwIfSpawnFailed();

    if (!ready) {
      throw new PgCanonInvariantError(
        "PGCANON_PGBOUNCER_TIMEOUT",
        `Timed out waiting for PgBouncer on 127.0.0.1:${port}: ${lastError instanceof Error ? lastError.message : String(lastError)}`,
        { cause: lastError },
      );
    }

    return {
      host: "127.0.0.1",
      port,
      database: options.database,
      urlFor,
      adminUrlFor,
      stop,
    };
  } catch (error) {
    try {
      await stop();
    } catch (cleanupError) {
      const primaryMsg = error instanceof Error ? error.message : String(error);
      const cleanupMsg =
        cleanupError instanceof Error ? cleanupError.message : String(cleanupError);
      throw new PgCanonInvariantError(
        "PGCANON_PGBOUNCER_CLEANUP_FAILED",
        `PgBouncer startup failed (${primaryMsg}); cleanup also failed (${cleanupMsg})`,
        {
          cause: new AggregateError([error, cleanupError], "PgBouncer startup and cleanup failed"),
        },
      );
    }
    throw error;
  }
}
