/**
 * Core invariant: Fault-campaign harness that runs one operation per trial through
 * a framing wire proxy (directly, or in front of / behind a transaction-mode
 * PgBouncer), cuts or perturbs the connection at an exact protocol message, then
 * lets PostgreSQL judge: after every client socket and backend of the trial is
 * gone, a clean superuser connection reads the committed truth and each lane's
 * judge compares it with what the library reported. Independently of the
 * library, every pooled release is audited against the proxy's own view of the
 * wire so no connection goes back to the pool inside a transaction.
 */

import { createRequire } from "node:module";
import { normalizePgConnectionString } from "@pgcanon/core/internal";
import {
  fromPgPool,
  isConnectionLossError,
  isPgCanonCommitUnknownError,
  isPgCanonInvariantError,
  type PgDriver,
} from "@pgcanon/tx";
import pg from "pg";
import {
  buildConnectionUrl,
  type ClonedDatabaseHandle,
  cloneTemplateDatabase,
  createPgDriver,
  type PgBouncerHandle,
  startPgBouncer,
  startWireProxy,
  type WireConnectionState,
  type WireFault,
  type WireFaultAction,
  type WireMessage,
  type WireProxyHandle,
} from "../../src/testing/index.js";

export const TENANT = "01960000-0000-7000-8000-00000000f001";
export const OWNER = "01960000-0000-7000-8000-00000000f011";
export const ROLE_PASSWORDS = {
  web: ["app_web", "pgcanon_app_web"],
  worker: ["app_worker", "pgcanon_app_worker"],
} as const;
export type AppRole = keyof typeof ROLE_PASSWORDS;

/** Where the proxy sits: in front of PostgreSQL, in front of PgBouncer, or between PgBouncer and PostgreSQL. */
export type WireRoute = "direct" | "bouncer-client" | "bouncer-server";

/** What the library reported for one trial, normalized across APIs. */
export type Reported =
  | { readonly kind: "applied"; readonly replayed: boolean; readonly value: unknown }
  | { readonly kind: "previewed"; readonly value: unknown }
  | { readonly kind: "rejected"; readonly reason: string; readonly code?: string | undefined }
  | { readonly kind: "commit_unknown" }
  | {
      readonly kind: "threw";
      readonly commitUnknown: boolean;
      readonly code: string | undefined;
      /** SQLSTATE of the first server error in the thrown error's `cause` chain. */
      readonly causeCode?: string | undefined;
      readonly message: string;
    }
  | { readonly kind: "hung" };

export function describeReported(r: Reported): string {
  switch (r.kind) {
    case "applied":
      return r.replayed ? "applied(replayed)" : "applied";
    case "rejected":
      return `rejected(${r.reason}${r.code !== undefined ? `:${r.code}` : ""})`;
    case "threw":
      return `threw(${r.commitUnknown ? "CommitUnknown" : (r.code ?? "error")}: ${r.message.slice(0, 120)})`;
    default:
      return r.kind;
  }
}

export function reportedFromError(error: unknown): Reported {
  const code =
    typeof error === "object" && error !== null && "code" in error
      ? String((error as { readonly code?: unknown }).code)
      : undefined;
  let causeCode: string | undefined;
  const seen = new Set<unknown>([error]);
  for (
    let cur = (error as { readonly cause?: unknown } | null)?.cause;
    typeof cur === "object" && cur !== null && !seen.has(cur);
    cur = (cur as { readonly cause?: unknown }).cause
  ) {
    seen.add(cur);
    const c = (cur as { readonly code?: unknown }).code;
    if (typeof c === "string" && /^[0-9A-Z]{5}$/.test(c)) {
      causeCode = c;
      break;
    }
  }
  return {
    kind: "threw",
    commitUnknown: isPgCanonCommitUnknownError(error),
    code: isPgCanonInvariantError(error) ? error.code : code,
    ...(causeCode !== undefined ? { causeCode } : {}),
    message: error instanceof Error ? error.message : String(error),
  };
}

/** Normalizes a `withScope` result. */
export function reportedFromScopeResult(res: {
  readonly status: string;
  readonly value?: unknown;
  readonly replayed?: boolean;
  readonly reason?: { readonly kind: string; readonly code?: unknown };
}): Reported {
  switch (res.status) {
    case "applied":
      return { kind: "applied", replayed: res.replayed === true, value: res.value };
    case "previewed":
      return { kind: "previewed", value: res.value };
    case "rejected":
      return {
        kind: "rejected",
        reason: res.reason?.kind ?? "?",
        code: typeof res.reason?.code === "string" ? res.reason.code : undefined,
      };
    case "commit_unknown":
      return { kind: "commit_unknown" };
    default:
      throw new Error(`Unknown withScope status ${res.status}`);
  }
}

export interface PoolOptions {
  readonly max?: number;
  /** pg `query_timeout` (ms) for stalled-connection trials. */
  readonly queryTimeoutMs?: number;
  /** Extra server settings sent as the startup `options` parameter (direct route only). */
  readonly serverOptions?: string;
  /** Startup `application_name`, so the proxy's frame log tells this pool's connections apart. */
  readonly applicationName?: string;
}

/** Per-trial context handed to a lane. */
export interface TrialContext {
  readonly env: WireEnv;
  /** Unique per trial; lanes use it as the marker and idempotency key. */
  readonly id: string;
  /** Opens a pool for `role` that goes through the faulty route; closed by the harness. */
  driver(role: AppRole, options?: PoolOptions): PgDriver;
  /** Lane scratch space shared between prepare, run and judge. */
  readonly scratch: Record<string, unknown>;
}

export interface Lane {
  readonly name: string;
  /** Pool options for the faulty driver (lanes that stall need a query timeout). */
  readonly pool?: PoolOptions;
  /** Black-hole every Sync/Query of the first connection by default, not only COMMIT. */
  readonly stallEverySync?: boolean;
  /**
   * Outcome categories (see `outcomeKey`) a sweep of this lane must produce, so the rules
   * written for them are known to have run.
   */
  readonly expectOutcomes?: readonly string[];
  /**
   * How the operation reports a server timeout (`25P03`/`25P04`) that ended its session
   * inside the transaction: `withScope` returns `rejected: TimedOut` with that SQLSTATE,
   * a standalone queue call throws the server's error, and the migration executor throws
   * its own error with the server's as the cause (default `"rejected"`).
   */
  readonly serverTimeoutReport?: "rejected" | "threw" | "wrapped";
  /**
   * Statements commit on their own (autocommit, or a script sent as one request), so an
   * unknown outcome does not need a `COMMIT` frame.
   */
  readonly commitsImplicitly?: boolean;
  /**
   * The operation destroys every connection it uses and never returns one to the pool, so
   * the fault-free run has nothing for the release audit or the idle probe to check.
   */
  readonly destroysConnections?: boolean;
  /** Retry prefixes that must open a second connection (default 1; keyed lanes 3). */
  readonly minRetryConnections?: number;
  /** Clean setup before faults are armed (uses direct, unproxied connections). */
  prepare?(ctx: TrialContext): Promise<void>;
  /** The operation under test; must not throw (normalize to `Reported`). */
  run(ctx: TrialContext): Promise<Reported>;
  /** Reads PostgreSQL's truth (directly) and returns violated rules, after the trial settled. */
  judge(ctx: TrialContext, reported: Reported, evidence: TrialEvidence): Promise<readonly string[]>;
}

/** What the proxy saw during one trial, for rules that depend on where a fault landed. */
export interface TrialEvidence {
  readonly faults: readonly WireFault[];
  /** Faults that matched a frame. */
  readonly fired: readonly WireFault[];
  readonly messages: readonly WireMessage[];
  /** Number of simple-query `COMMIT` statements the trial's clients wrote to their sockets. */
  readonly commitsSent?: number;
}

/** Proxied connections that opened a transaction (sent `BEGIN`) during the trial. */
export function transactionConnections(messages: readonly WireMessage[]): ReadonlySet<number> {
  const out = new Set<number>();
  for (const m of messages) {
    if (
      m.direction === "frontend" &&
      (m.type === "Q" || m.type === "P") &&
      /^BEGIN\b/i.test(m.detail ?? "")
    ) {
      out.add(m.connection);
    }
  }
  return out;
}

export interface TrialResult {
  readonly lane: string;
  readonly route: WireRoute;
  readonly label: string;
  readonly faults: readonly WireFault[];
  readonly reported: Reported;
  readonly violations: readonly string[];
  readonly firedFaults: number;
  /** Exact fault entries that matched a frame during the trial. */
  readonly fired?: readonly WireFault[];
  readonly messages?: readonly WireMessage[];
  /** Pooled releases the audit checked, and idle connections the probe asked. */
  readonly audited: { readonly releasesForReuse: number; readonly probed: number };
}

export interface WireEnv {
  readonly route: WireRoute;
  readonly clone: ClonedDatabaseHandle;
  readonly proxy: WireProxyHandle;
  readonly bouncer: PgBouncerHandle | undefined;
  /** Superuser connection to the clone database, never proxied. */
  readonly admin: PgDriver;
  /** Unproxied application-role drivers for clean setup and follow-up retries. */
  readonly directWeb: PgDriver;
  readonly directWorker: PgDriver;
  readonly direct: (role: AppRole) => PgDriver;
  /** URL of `role` through the faulty route. */
  urlFor(role: AppRole): string;
  close(): Promise<void>;
}

const MARKER_AND_QUEUE_DDL = `
SET ROLE migrator;
CREATE TABLE public.wire_markers (
  tenant_id uuid NOT NULL,
  seq bigint GENERATED ALWAYS AS IDENTITY,
  marker text NOT NULL,
  PRIMARY KEY (tenant_id, seq)
);
CREATE INDEX wire_markers_marker ON public.wire_markers (marker);
ALTER TABLE public.wire_markers ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.wire_markers FORCE ROW LEVEL SECURITY;
REVOKE ALL ON public.wire_markers FROM PUBLIC;
GRANT SELECT, INSERT ON public.wire_markers TO app_web, app_worker;
CREATE POLICY wire_markers_web ON public.wire_markers FOR ALL TO app_web
  USING ((SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id()))
  WITH CHECK ((SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id()));
CREATE POLICY wire_markers_worker ON public.wire_markers FOR ALL TO app_worker
  USING ((SELECT app.scope_kind()) IN ('worker', 'system'))
  WITH CHECK ((SELECT app.scope_kind()) IN ('worker', 'system'));

CREATE TABLE public.wire_migration_rows (
  marker text NOT NULL,
  n integer NOT NULL,
  PRIMARY KEY (marker, n)
);
REVOKE ALL ON public.wire_migration_rows FROM PUBLIC;
GRANT SELECT, INSERT ON public.wire_migration_rows TO app_worker;

CREATE TABLE public.wire_jobs (
  id uuid PRIMARY KEY,
  status text NOT NULL DEFAULT 'pending'
    CONSTRAINT wire_jobs_status_check CHECK (status IN ('pending', 'processing', 'delivered', 'failed')),
  attempts integer NOT NULL DEFAULT 0,
  lease_epoch uuid,
  available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  delivered_at timestamptz,
  updated_at timestamptz NOT NULL DEFAULT pg_catalog.now()
);
CREATE TABLE public.wire_tiles (
  id uuid PRIMARY KEY,
  dirty_rev bigint NOT NULL DEFAULT 1,
  attempted_rev bigint,
  lease_epoch bigint NOT NULL DEFAULT 0,
  status text NOT NULL DEFAULT 'pending'
    CONSTRAINT wire_tiles_status_check CHECK (status IN ('pending', 'processing', 'done')),
  attempts integer NOT NULL DEFAULT 0,
  available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  updated_at timestamptz NOT NULL DEFAULT pg_catalog.now()
);
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['public.wire_jobs', 'public.wire_tiles'] LOOP
    EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %s FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('REVOKE ALL ON TABLE %s FROM PUBLIC', t);
    EXECUTE format('GRANT SELECT ON TABLE %s TO app_worker', t);
    EXECUTE format(
      'CREATE POLICY %I ON %s AS RESTRICTIVE FOR ALL TO app_worker USING ((SELECT app.scope_kind()) IN (''worker'', ''system'')) WITH CHECK ((SELECT app.scope_kind()) IN (''worker'', ''system''))',
      replace(t, 'public.', '') || '_ceiling', t);
    EXECUTE format(
      'CREATE POLICY %I ON %s FOR SELECT TO app_worker USING ((SELECT app.scope_kind()) IN (''worker'', ''system''))',
      replace(t, 'public.', '') || '_select', t);
    EXECUTE format(
      'CREATE POLICY %I ON %s FOR UPDATE TO app_worker USING ((SELECT app.scope_kind()) IN (''worker'', ''system'')) WITH CHECK ((SELECT app.scope_kind()) IN (''worker'', ''system''))',
      replace(t, 'public.', '') || '_update', t);
  END LOOP;
END $$;
GRANT UPDATE (status, attempts, lease_epoch, available_at, delivered_at, updated_at) ON public.wire_jobs TO app_worker;
GRANT UPDATE (status, attempts, attempted_rev, lease_epoch, available_at, updated_at) ON public.wire_tiles TO app_worker;
RESET ROLE;
`;

const parsePgConnectionString = createRequire(
  new URL("../../../core/package.json", import.meta.url),
)("pg-connection-string").parse as (url: string) => {
  readonly host?: string | null;
  readonly port?: string | null;
};

function normalizeHostForCompare(host: string): string {
  return host.replace(/^\[(.*)\]$/, "$1").toLowerCase();
}

export function hostPortOf(url: string): { readonly host: string; readonly port: number } {
  const trimmed = url.trim();
  if (trimmed.length === 0 || trimmed.startsWith("/")) {
    throw new Error("wire-faults harness requires a TCP PostgreSQL connection string");
  }
  const normalized = normalizePgConnectionString(trimmed);
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(normalized);
  } catch {
    throw new Error("wire-faults harness could not parse PostgreSQL connection string");
  }
  if (parsedUrl.protocol !== "postgres:" && parsedUrl.protocol !== "postgresql:") {
    throw new Error(
      "wire-faults harness requires a postgres:// or postgresql:// connection string",
    );
  }
  if (parsedUrl.hostname.includes(",")) {
    throw new Error("wire-faults harness does not support multi-host connection strings");
  }
  let queryHost: string | undefined;
  let queryPort: string | undefined;
  for (const [key, value] of parsedUrl.searchParams.entries()) {
    const lower = key.toLowerCase();
    if (lower === "hostaddr") {
      throw new Error("wire-faults harness does not support hostaddr connection overrides");
    }
    if (lower === "host") {
      if (value.length === 0 || value.startsWith("/") || value.includes(",")) {
        throw new Error(
          "wire-faults harness does not support Unix-socket, empty, or multi-host ?host= overrides",
        );
      }
      queryHost = value;
    } else if (lower === "port") {
      if (value.includes(",") || !/^\d+$/.test(value)) {
        throw new Error("wire-faults harness received invalid or multi-port ?port= override");
      }
      queryPort = value;
    }
  }
  if (parsedUrl.hostname.length > 0 && queryHost !== undefined) {
    if (normalizeHostForCompare(parsedUrl.hostname) !== normalizeHostForCompare(queryHost)) {
      throw new Error(
        "wire-faults harness rejected conflicting authority host and ?host= query override",
      );
    }
  }
  const authorityPort = parsedUrl.port.length > 0 ? parsedUrl.port : "5432";
  if (parsedUrl.hostname.length > 0 && queryPort !== undefined && authorityPort !== queryPort) {
    throw new Error(
      "wire-faults harness rejected conflicting authority port and ?port= query override",
    );
  }
  const pgParsed = parsePgConnectionString(normalized);
  const host = pgParsed.host ?? undefined;
  if (host === undefined || host.length === 0 || host.startsWith("/") || host.includes(",")) {
    throw new Error("wire-faults harness requires a single TCP target host");
  }
  const portText = pgParsed.port ?? "5432";
  if (!/^\d+$/.test(portText)) {
    throw new Error("wire-faults harness requires a valid numeric TCP port");
  }
  const port = Number.parseInt(portText, 10);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error("wire-faults harness TCP port must be between 1 and 65535");
  }
  return { host, port };
}

/** Builds a test environment on a fresh clone of the Anti-Todo template. */
export async function createWireEnv(options: {
  readonly adminUrl: string;
  readonly templateName: string;
  readonly route: WireRoute;
  readonly cloneName: string;
}): Promise<WireEnv> {
  const clone = await cloneTemplateDatabase(
    {
      adminUrl: options.adminUrl,
      templateName: options.templateName,
      connectRoles: ["migrator", "app_web", "app_worker"],
    },
    options.cloneName,
  );
  const cleanups: Array<() => Promise<void>> = [() => clone.drop()];
  const closeAll = async (): Promise<void> => {
    for (const cleanup of cleanups.splice(0).reverse()) {
      await cleanup().catch(() => {});
    }
  };
  try {
    const adminCloneUrl = buildConnectionUrl(options.adminUrl, { database: clone.dbName });
    const admin = createPgDriver({ connectionString: adminCloneUrl, max: 2 });
    cleanups.push(() => admin.close());
    await admin.execScript?.(MARKER_AND_QUEUE_DDL);
    await seedTenant(admin);

    const roleUrl = (role: AppRole): string => {
      const [name, password] = ROLE_PASSWORDS[role];
      return clone.urlFor(name, password);
    };
    const directWeb = createPgDriver({ connectionString: roleUrl("web"), max: 2 });
    const directWorker = createPgDriver({ connectionString: roleUrl("worker"), max: 2 });
    cleanups.push(
      () => directWeb.close(),
      () => directWorker.close(),
    );

    const pgTarget = hostPortOf(options.adminUrl);
    let proxy: WireProxyHandle;
    let bouncer: PgBouncerHandle | undefined;
    const users = Object.values(ROLE_PASSWORDS).map(([username, password]) => ({
      username,
      password,
    }));
    if (options.route === "direct") {
      proxy = await startWireProxy({ targetHost: pgTarget.host, targetPort: pgTarget.port });
      cleanups.push(() => proxy.stop());
    } else if (options.route === "bouncer-client") {
      bouncer = await startPgBouncer({
        targetHost: pgTarget.host,
        targetPort: pgTarget.port,
        database: clone.dbName,
        users,
        defaultPoolSize: 4,
        // Cut server logins must not leave the next trial waiting out PgBouncer's 15 s backoff.
        serverLoginRetrySeconds: 0,
        adminUsers: [ROLE_PASSWORDS.web[0]],
      });
      const started = bouncer;
      cleanups.push(() => started.stop());
      proxy = await startWireProxy({ targetHost: started.host, targetPort: started.port });
      cleanups.push(() => proxy.stop());
    } else {
      proxy = await startWireProxy({ targetHost: pgTarget.host, targetPort: pgTarget.port });
      const startedProxy = proxy;
      cleanups.push(() => startedProxy.stop());
      bouncer = await startPgBouncer({
        targetHost: proxy.host,
        targetPort: proxy.port,
        database: clone.dbName,
        users,
        defaultPoolSize: 4,
        // Cut server logins must not leave the next trial waiting out PgBouncer's 15 s backoff.
        serverLoginRetrySeconds: 0,
        adminUsers: [ROLE_PASSWORDS.web[0]],
      });
      const started = bouncer;
      cleanups.push(() => started.stop());
    }
    const route = options.route;
    const faultyUrl = (role: AppRole): string => {
      const [name, password] = ROLE_PASSWORDS[role];
      if (route === "direct") return proxy.urlFor(roleUrl(role));
      if (route === "bouncer-client") {
        if (bouncer === undefined) throw new Error("bouncer missing");
        return proxy.urlFor(bouncer.urlFor(name, password));
      }
      if (bouncer === undefined) throw new Error("bouncer missing");
      return bouncer.urlFor(name, password);
    };
    const env: WireEnv = {
      route,
      clone,
      proxy,
      bouncer,
      admin,
      directWeb,
      directWorker,
      direct: (role) => (role === "web" ? directWeb : directWorker),
      urlFor: faultyUrl,
      close: async () => {
        await closeBouncerConsole(env);
        await closeAll();
      },
    };
    return env;
  } catch (error) {
    await closeAll();
    throw error;
  }
}

async function seedTenant(admin: PgDriver): Promise<void> {
  const conn = await admin.connect();
  try {
    await conn.query("BEGIN");
    await conn.query("SET CONSTRAINTS public.tenants_last_owner DEFERRED");
    await conn.query(
      "INSERT INTO public.users (id, email, name) VALUES ($1::uuid, 'wire-owner@example.com', 'Owner')",
      [OWNER],
    );
    await conn.query(
      "INSERT INTO public.tenants (id, name, created_by) VALUES ($1::uuid, 'Wire', $2::uuid)",
      [TENANT, OWNER],
    );
    await conn.query(
      "INSERT INTO public.tenant_members (tenant_id, user_id, role) VALUES ($1::uuid, $2::uuid, 'owner')",
      [TENANT, OWNER],
    );
    await conn.query("COMMIT");
  } finally {
    conn.release();
  }
}

/** Counts committed marker rows for `marker`. */
export async function countMarkers(env: WireEnv, marker: string): Promise<number> {
  const res = await env.admin.query<{ readonly n: string }>(
    "SELECT count(*)::text AS n FROM public.wire_markers WHERE marker = $1",
    [marker],
  );
  return Number.parseInt(res.rows[0]?.n ?? "0", 10);
}

/** Counts committed receipts for idempotency key `key`. */
export async function countReceipts(env: WireEnv, key: string): Promise<number> {
  const res = await env.admin.query<{ readonly n: string }>(
    "SELECT count(*)::text AS n FROM public.command_receipts WHERE idempotency_key = $1",
    [key],
  );
  return Number.parseInt(res.rows[0]?.n ?? "0", 10);
}

interface ClientWireView {
  lastReady: string | undefined;
  port: number | undefined;
}

/**
 * Audits every release of a pooled client: a client handed back for reuse must be idle
 * by its own last `ReadyForQuery`, have no query in flight, and (when the proxy carries
 * its socket) be idle with nothing unanswered by the proxy's independent view.
 */
class ReleaseAudit {
  readonly violations: string[] = [];
  readonly views = new WeakMap<pg.PoolClient, ClientWireView>();
  releasesForReuse = 0;
  /** COMMITs the trial's clients handed to their sockets (pg writes a Query frame for each). */
  commitsSent = 0;

  constructor(private readonly proxy: WireProxyHandle | undefined) {}

  attach(pool: pg.Pool): void {
    pool.on("connect", (client) => {
      const internals = client as unknown as {
        readonly connection?: {
          readonly stream?: { readonly localPort?: number };
          on(event: string, listener: (msg: { readonly status?: string }) => void): void;
        };
        getTransactionStatus?(): unknown;
      };
      const view: ClientWireView = {
        lastReady: undefined,
        port: internals.connection?.stream?.localPort,
      };
      if (internals.connection === undefined || view.port === undefined) {
        this.violations.push(
          `the release audit cannot see a pooled client (connection ${internals.connection === undefined ? "missing" : "present"}, local port ${String(view.port)}): pg internals changed`,
        );
      }
      // pg-pool emits "connect" from inside pg's handler for the startup ReadyForQuery, before
      // pg stores its status, so seed from it one microtask later (before any caller can
      // release the client). Every later ReadyForQuery updates it through the listener below.
      queueMicrotask(() => {
        const status = internals.getTransactionStatus?.();
        if (view.lastReady !== undefined) return;
        if (typeof status === "string") {
          view.lastReady = status;
        } else {
          this.violations.push(
            `the release audit cannot read a pooled client's ReadyForQuery status (${String(status)}): pg internals changed`,
          );
        }
      });
      // pg calls `connection.query(text)` only when it writes a simple Query to the socket,
      // never for a statement still queued or one the driver refused to send.
      const wire = internals.connection as { query?: (text: string) => unknown } | undefined;
      const writeQuery = wire?.query;
      if (wire !== undefined && typeof writeQuery === "function") {
        wire.query = (text: string) => {
          if (
            text
              .replace(/\/\*[\s\S]*?\*\//g, "")
              .trim()
              .toUpperCase() === "COMMIT"
          ) {
            this.commitsSent += 1;
          }
          return writeQuery.call(wire, text);
        };
      }
      internals.connection?.on("readyForQuery", (msg) => {
        view.lastReady = msg.status;
      });
      this.views.set(client, view);
    });
    pool.on("release", (err: unknown, client: pg.PoolClient) => {
      if (err) return;
      this.releasesForReuse += 1;
      const view = this.views.get(client);
      const internals = client as unknown as {
        readonly _activeQuery?: unknown;
        readonly _queryQueue?: readonly unknown[];
      };
      if (view?.lastReady !== "I") {
        this.violations.push(
          `connection returned to the pool with client-side ReadyForQuery status ${String(view?.lastReady)}`,
        );
      }
      if (!("_activeQuery" in internals) || !Array.isArray(internals._queryQueue)) {
        this.violations.push(
          "the release audit cannot see whether a query is in flight: pg internals changed",
        );
      } else if (internals._activeQuery != null || internals._queryQueue.length > 0) {
        this.violations.push("connection returned to the pool with a query in flight");
      }
      if (this.proxy !== undefined) {
        const wire: WireConnectionState | undefined =
          view?.port === undefined ? undefined : this.proxy.connectionByClientPort(view.port);
        if (wire === undefined) {
          this.violations.push(
            `the proxy has no connection for a released client (local port ${String(view?.port)})`,
          );
        } else if (wire.lastReadyStatus !== "I" || wire.unansweredSyncs > 0) {
          this.violations.push(
            `connection returned to the pool while the wire shows status ${String(wire.lastReadyStatus)} with ${wire.unansweredSyncs} unanswered Sync/Query`,
          );
        }
      }
    });
  }
}

const TRIAL_DEADLINE_MS = 45_000;
const PROBE_DEADLINE_MS = 5_000;

export interface ProbeAuditView {
  readonly views: WeakMap<pg.PoolClient, ClientWireView>;
}

/**
 * Asks the server about every connection a pool still holds idle once the operation has
 * returned: each one runs a query and the server's own `ReadyForQuery` status must say
 * idle. Only a verified healthy round-trip increments `probed`. Connection-loss errors are
 * tolerated solely on client ports explicitly recorded as closed by a fault.
 */
export async function probePooledConnections(
  pools: readonly pg.Pool[],
  audit: ProbeAuditView,
  expectedClosedPorts?: ReadonlySet<number>,
): Promise<{ readonly problems: string[]; readonly probed: number }> {
  const problems: string[] = [];
  let probed = 0;
  const idle: Array<{ readonly client: pg.PoolClient }> = [];
  for (const pool of pools) {
    const entries = (pool as unknown as { readonly _idle?: unknown })._idle;
    // pg-pool's idleCount is this array's length, so check the entries' shape instead.
    if (
      !Array.isArray(entries) ||
      entries.some(
        (e) => typeof (e as { client?: { query?: unknown } } | null)?.client?.query !== "function",
      )
    ) {
      problems.push(
        `the probe cannot list the pool's idle connections (_idle is ${Array.isArray(entries) ? "an array of unexpected entries" : typeof entries}): pg-pool internals changed`,
      );
      continue;
    }
    idle.push(...(entries as Array<{ readonly client: pg.PoolClient }>));
  }
  for (const { client } of idle) {
    const view = audit.views.get(client);
    let timer: NodeJS.Timeout | undefined;
    const outcome = await Promise.race([
      client.query("SELECT 1").then(
        () => ({ kind: "answered" as const }),
        (error: unknown) =>
          // The pool's own query_timeout (stall plans) answers for a silent connection.
          error instanceof Error && error.message === "Query read timeout"
            ? ({ kind: "silent" } as const)
            : {
                kind: "failed" as const,
                error,
                code: (error as { readonly code?: unknown } | null)?.code,
                message: error instanceof Error ? error.message : String(error),
              },
      ),
      new Promise<{ readonly kind: "silent" }>((resolve) => {
        timer = setTimeout(() => resolve({ kind: "silent" }), PROBE_DEADLINE_MS);
      }),
    ]);
    if (timer !== undefined) clearTimeout(timer);
    if (outcome.kind === "silent") {
      problems.push("a connection the pool holds idle did not answer a probe query");
    } else if (outcome.kind === "failed") {
      const expectedPostFaultClose =
        view?.port !== undefined &&
        expectedClosedPorts?.has(view.port) === true &&
        isConnectionLossError(outcome.error);
      if (outcome.code === "25P02") {
        problems.push("a connection the pool holds idle is inside an aborted transaction");
      } else if (!expectedPostFaultClose) {
        problems.push(
          `a connection the pool holds idle failed a probe query (${String(outcome.code ?? "no-code")}: ${outcome.message})`,
        );
      }
    } else if (view !== undefined && view.lastReady !== "I") {
      problems.push(
        `a connection the pool holds idle reports ReadyForQuery status ${String(view.lastReady)} to a probe`,
      );
    } else {
      probed += 1;
    }
  }
  return { problems, probed };
}

async function waitUntilSettled(
  env: WireEnv,
  pids: readonly number[],
): Promise<string | undefined> {
  // Truth is final only when no backend that served the trial can still commit:
  // every backend the proxy saw is gone (direct route), and no other client backend
  // of this database is inside a transaction (PgBouncer routes keep idle server links).
  const deadline = Date.now() + 15_000;
  for (;;) {
    const res = await env.admin.query<{ readonly alive: string; readonly busy: string }>(
      `SELECT
         count(*) FILTER (WHERE pid = ANY($1::int[]))::text AS alive,
         count(*) FILTER (WHERE state IS DISTINCT FROM 'idle')::text AS busy
       FROM pg_catalog.pg_stat_activity
      WHERE datname = pg_catalog.current_database()
        AND backend_type = 'client backend'
        AND pid <> pg_catalog.pg_backend_pid()`,
      [env.route === "direct" ? pids : []],
    );
    const alive = Number.parseInt(res.rows[0]?.alive ?? "0", 10);
    const busy = Number.parseInt(res.rows[0]?.busy ?? "0", 10);
    if (alive === 0 && busy === 0) return undefined;
    if (Date.now() > deadline) {
      return `backends did not settle: ${alive} trial backend(s) alive, ${busy} busy`;
    }
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

/**
 * Between PgBouncer and PostgreSQL, the frames a trial sees depend on which server links
 * PgBouncer still has pooled. Every trial on that route therefore starts with none: the
 * first query logs in afresh, so a recorded frame index means the same frame every time.
 */
async function dropBouncerServerLinks(env: WireEnv): Promise<void> {
  if (env.route !== "bouncer-server" || env.bouncer === undefined) return;
  // One console connection for the whole campaign (a fresh one per trial churns loopback
  // ports fast enough to collide with TIME_WAIT and hang), every step bounded.
  for (let attempt = 1; ; attempt += 1) {
    const consoleClient = await bouncerConsole(env, env.bouncer);
    try {
      const db = env.bouncer.database;
      await consoleClient.query(`KILL ${db}`);
      await consoleClient.query(`RESUME ${db}`);
      const servers = await consoleClient.query<{ readonly database: string }>("SHOW SERVERS");
      const left = servers.rows.filter((r) => r.database === db).length;
      if (left > 0) throw new Error(`PgBouncer still holds ${left} server link(s) after KILL`);
      return;
    } catch (error) {
      consoles.delete(env);
      consoleClient.connection.stream.destroy();
      if (attempt >= 3) throw error;
    }
  }
}

const consoles = new WeakMap<WireEnv, pg.Client>();

async function bouncerConsole(env: WireEnv, bouncer: PgBouncerHandle): Promise<pg.Client> {
  const existing = consoles.get(env);
  if (existing !== undefined) return existing;
  const [user, password] = ROLE_PASSWORDS.web;
  const consoleClient = new pg.Client({
    connectionString: bouncer.adminUrlFor(user, password),
    connectionTimeoutMillis: 5_000,
    query_timeout: 5_000,
  });
  consoleClient.on("error", () => {});
  try {
    await consoleClient.connect();
  } catch (error) {
    consoleClient.connection.stream.destroy();
    throw error;
  }
  consoles.set(env, consoleClient);
  return consoleClient;
}

/** Closes the campaign's PgBouncer console connection, if one was opened. */
async function closeBouncerConsole(env: WireEnv): Promise<void> {
  const consoleClient = consoles.get(env);
  consoles.delete(env);
  if (consoleClient === undefined) return;
  await Promise.race([consoleClient.end().catch(() => {}), sleepMs(2_000)]);
  consoleClient.connection.stream.destroy();
}

const sleepMs = (ms: number): Promise<void> =>
  new Promise((resolve) => setTimeout(resolve, ms).unref());

/**
 * What a hung trial was waiting on: each pool client's socket and query state, what the
 * proxy saw on each connection, and (behind PgBouncer) PgBouncer's own view.
 */
async function describeHang(env: WireEnv, pools: readonly pg.Pool[]): Promise<string> {
  type ClientInternals = pg.Client & {
    readonly _queryable?: boolean;
    readonly _ending?: boolean;
    readonly _ended?: boolean;
    readonly _connected?: boolean;
    readonly _activeQuery?: { readonly text?: string } | null;
    readonly _queryQueue?: ReadonlyArray<{ readonly text?: string }>;
  };
  const parts: string[] = [];
  for (const [i, pool] of pools.entries()) {
    const clients = (pool as unknown as { readonly _clients: readonly ClientInternals[] })._clients;
    parts.push(
      `pool${i} total=${pool.totalCount} idle=${pool.idleCount} waiting=${pool.waitingCount}`,
    );
    for (const c of clients) {
      const stream = c.connection.stream as import("node:net").Socket;
      parts.push(
        `  client port=${String(stream.localPort)} destroyed=${String(stream.destroyed)} state=${stream.readyState} connected=${String(c._connected)} queryable=${String(c._queryable)} ending=${String(c._ending)} ended=${String(c._ended)} active=${JSON.stringify(c._activeQuery?.text?.slice(0, 40) ?? null)} queued=${String(c._queryQueue?.length)} next=${JSON.stringify(c._queryQueue?.[0]?.text?.slice(0, 60) ?? null)}`,
      );
    }
  }
  for (const w of env.proxy.connections()) {
    parts.push(
      `  wire c${w.connection} clientPort=${String(w.clientPort)} closed=${String(w.closed)} cut=${w.cutBy === undefined ? "-" : `${w.cutBy.direction}#${w.cutBy.index}`} ready=${String(w.lastReadyStatus)} unanswered=${w.unansweredSyncs}`,
    );
  }
  if (env.bouncer !== undefined) {
    try {
      const consoleClient = await bouncerConsole(env, env.bouncer);
      for (const command of ["SHOW POOLS", "SHOW CLIENTS", "SHOW SERVERS"]) {
        const res = await consoleClient.query<Record<string, unknown>>(command);
        const rows = res.rows
          .filter((r) => r["database"] === env.bouncer?.database)
          .map((r) =>
            command === "SHOW POOLS"
              ? `cl_active=${String(r["cl_active"])} cl_waiting=${String(r["cl_waiting"])} sv_active=${String(r["sv_active"])} sv_idle=${String(r["sv_idle"])} sv_used=${String(r["sv_used"])} sv_login=${String(r["sv_login"])} maxwait=${String(r["maxwait"])}`
              : `${String(r["state"])}:${String(r["port"])}`,
          );
        parts.push(`  pgbouncer ${command}: ${rows.join(", ") || "none"}`);
      }
    } catch (error) {
      parts.push(
        `  pgbouncer console failed: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }
  return parts.join("\n");
}

/**
 * Ends `pool`, bounded: a client the operation never gave back (a hung trial) cannot keep
 * the campaign waiting. Returns a problem when the pool had to be torn down by force.
 */
async function endPool(pool: pg.Pool): Promise<string | undefined> {
  const ended = pool.end().then(
    () => true,
    () => true,
  );
  if (await Promise.race([ended, sleepMs(5_000).then(() => false)])) return undefined;
  const clients = (pool as unknown as { readonly _clients: readonly pg.Client[] })._clients;
  for (const client of clients) client.connection.stream.destroy();
  await Promise.race([ended, sleepMs(5_000)]);
  return `a pool could not close within 5 s (${clients.length} client(s) still checked out); destroyed`;
}

let trialCounter = 0;

/** Runs `lane` once under `faults` and returns its evidence. */
export async function runTrial(
  env: WireEnv,
  lane: Lane,
  faults: readonly WireFault[],
  label: string,
): Promise<TrialResult> {
  trialCounter += 1;
  const id = `${lane.name}-${process.pid}-${trialCounter}`;
  const pools: pg.Pool[] = [];
  const audit = new ReleaseAudit(env.route === "bouncer-server" ? undefined : env.proxy);
  const ctx: TrialContext = {
    env,
    id,
    scratch: {},
    driver(role, poolOptions) {
      const merged = { ...lane.pool, ...poolOptions };
      const pool = new pg.Pool({
        connectionString: env.urlFor(role),
        max: merged.max ?? 2,
        connectionTimeoutMillis: 10_000,
        ...(merged.queryTimeoutMs !== undefined ? { query_timeout: merged.queryTimeoutMs } : {}),
        ...(merged.serverOptions !== undefined ? { options: merged.serverOptions } : {}),
        ...(merged.applicationName !== undefined
          ? { application_name: merged.applicationName }
          : {}),
      });
      pool.on("error", () => {});
      audit.attach(pool);
      pools.push(pool);
      return fromPgPool(pool);
    },
  };
  await lane.prepare?.(ctx);
  audit.commitsSent = 0;
  await dropBouncerServerLinks(env);
  env.proxy.reset(faults);

  let reported: Reported;
  let timer: NodeJS.Timeout | undefined;
  try {
    reported = await Promise.race([
      lane.run(ctx).catch((error: unknown) => reportedFromError(error)),
      new Promise<Reported>((resolve) => {
        timer = setTimeout(() => resolve({ kind: "hung" }), TRIAL_DEADLINE_MS);
      }),
    ]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }

  const hangEvidence = reported.kind === "hung" ? await describeHang(env, pools) : undefined;
  // Wait for any in-flight async intercept hooks to settle before reading failures or resetting epoch.
  const interceptsSettled = await env.proxy.quiesce(5_000);
  const wireConnections = env.proxy.connections();
  const fired = env.proxy.firedFaults();
  const proxyFailures = env.proxy.failures();
  const messages = env.proxy.messages();
  // Disarm faults first so a probe cannot trip a plan the operation never reached.
  env.proxy.reset([]);
  const expectedClosedPorts =
    env.route === "bouncer-server"
      ? undefined
      : new Set(
          wireConnections
            .filter((c) => c.closed && c.clientPort !== undefined)
            .map((c) => c.clientPort as number),
        );
  const resetCut = wireConnections.some(
    ({ cutBy }) => cutBy?.action.kind === "cut" && cutBy.action.mode === "reset",
  );
  if (env.route === "bouncer-server" && resetCut) {
    // The proxy sends an RST 20 ms after it marks the connection cut. Until then PgBouncer
    // takes the link for a live one and would give it to the probe.
    await new Promise((resolve) => setTimeout(resolve, 40));
  }
  const probe = await probePooledConnections(pools, audit, expectedClosedPorts);
  const poolProblems = (await Promise.all(pools.map(endPool))).filter(
    (p): p is string => p !== undefined,
  );
  if (env.route !== "bouncer-server") env.proxy.destroyAll();
  const pids = wireConnections
    .map((c) => c.backendPid)
    .filter((pid): pid is number => pid !== undefined);
  const settleProblem = await waitUntilSettled(env, pids);
  env.proxy.reset([]);

  const violations: string[] = [...audit.violations];
  if (!interceptsSettled) {
    violations.push("in-flight wire-proxy intercept(s) did not settle within 5000ms");
  }
  // An unknown outcome is true only for a COMMIT that was sent: before that, PostgreSQL
  // has rolled back and the library must say so (or retry).
  const saidUnknown =
    reported.kind === "commit_unknown" || (reported.kind === "threw" && reported.commitUnknown);
  if (saidUnknown && audit.commitsSent === 0 && lane.commitsImplicitly !== true) {
    violations.push(`reported ${describeReported(reported)} although no client sent COMMIT`);
  }
  // A fault that could not do what it says (a kill that failed, an invalid split) makes
  // the trial meaningless; never let it pass as if the fault had happened.
  if (reported.kind === "hung") {
    violations.push(`operation did not finish (hung); evidence: ${hangEvidence ?? "none"}`);
  }
  for (const failure of proxyFailures) {
    violations.push(
      `fault on c${failure.connection} could not be applied: ${failure.error instanceof Error ? failure.error.message : String(failure.error)}`,
    );
  }
  violations.push(...probe.problems);
  violations.push(...poolProblems);
  if (settleProblem !== undefined) violations.push(settleProblem);
  violations.push(
    ...(await lane.judge(ctx, reported, {
      faults,
      fired,
      messages,
      commitsSent: audit.commitsSent,
    })),
  );
  return {
    lane: lane.name,
    route: env.route,
    label,
    faults,
    reported,
    violations,
    firedFaults: fired.length,
    fired,
    messages,
    audited: { releasesForReuse: audit.releasesForReuse, probed: probe.probed },
  };
}

/** Records one fault-free run and returns the frames seen per connection and direction. */
export async function recordLane(
  env: WireEnv,
  lane: Lane,
): Promise<{ readonly result: TrialResult; readonly messages: readonly WireMessage[] }> {
  const result = await runTrial(env, lane, [], "record");
  // A fault-free run that released nothing for reuse, or left nothing to probe, would let
  // every faulted trial pass the release audit and probe without checking anything.
  const unchecked: string[] = [];
  if (lane.destroysConnections === true) {
    if (result.audited.releasesForReuse !== 0) {
      unchecked.push("a lane that destroys its connections released one for reuse");
    }
  } else if (result.audited.releasesForReuse === 0) {
    unchecked.push(
      "the fault-free run released no connection for reuse, so the release audit checked nothing",
    );
  }
  if (lane.destroysConnections !== true && result.audited.probed === 0) {
    unchecked.push("the fault-free run left no idle connection to probe");
  }
  const checked =
    unchecked.length === 0
      ? result
      : { ...result, violations: [...result.violations, ...unchecked] };
  return { result: checked, messages: result.messages ?? [] };
}

/** `T(detail)` for a recorded frame. */
export function describeFrameShort(m: WireMessage): string {
  return `${m.type}${m.detail !== undefined ? `(${m.detail})` : ""}`;
}

/**
 * Every distinct single-cut plan on `connection` derived from a recorded run: a cut after
 * each frame, and a cut before a frame only where the connection's previous frame went the
 * other way (or there is none). "After frame k" and "before frame k+1" deliver the same
 * bytes in both directions when both frames go the same way with nothing logged between
 * them on that connection (other connections' frames do not matter): the peers react only
 * to frames that change direction. A trace of the old plan set showed every dropped
 * "before" plan ending exactly like its "after" twin.
 */
export function singleCutPlans(
  messages: readonly WireMessage[],
  connection: number,
  options: { readonly mode?: "close" | "reset" } = {},
): Array<{
  readonly label: string;
  readonly faults: readonly WireFault[];
  readonly targets: readonly WireMessage[];
}> {
  const plans: Array<{
    readonly label: string;
    readonly faults: readonly WireFault[];
    readonly targets: readonly WireMessage[];
  }> = [];
  let previous: WireMessage | undefined;
  for (const m of messages) {
    if (m.connection !== connection) continue;
    const whens =
      previous?.direction === m.direction ? (["after"] as const) : (["before", "after"] as const);
    previous = m;
    for (const when of whens) {
      const action: WireFaultAction = {
        kind: "cut",
        when,
        ...(options.mode !== undefined ? { mode: options.mode } : {}),
      };
      plans.push({
        label: `c${connection} ${m.direction}#${m.index} ${describeFrameShort(m)} cut-${when}${options.mode === "reset" ? "-rst" : ""}`,
        faults: [{ connection, direction: m.direction, index: m.index, action }],
        targets: [m],
      });
    }
  }
  return plans;
}

/** Locates the frontend `Query` frame carrying `COMMIT` on `connection`. */
export function findCommitFrame(
  messages: readonly WireMessage[],
  connection: number,
): WireMessage | undefined {
  return messages.find(
    (m) =>
      m.connection === connection &&
      m.direction === "frontend" &&
      m.type === "Q" &&
      m.detail?.toUpperCase() === "COMMIT",
  );
}

/** Formats a failing trial for a test failure message, with the frames around the fault. */
export function formatFailure(result: TrialResult): string {
  const lines = [
    `[${result.route}] ${result.lane} :: ${result.label}`,
    `  reported: ${describeReported(result.reported)}`,
    ...result.violations.map((v) => `  VIOLATION: ${v}`),
    `  seed: ${JSON.stringify(result.faults, (_k, v) => (typeof v === "function" ? "<fn>" : v))}`,
  ];
  if (result.messages !== undefined) {
    lines.push(
      `  wire: ${result.messages
        .map(
          (m) =>
            `${m.connection}${m.direction === "frontend" ? ">" : "<"}${m.index}${m.type}${m.detail !== undefined ? `(${m.detail})` : ""}`,
        )
        .join(" ")}`,
    );
  }
  return lines.join("\n");
}

/** Waits until `pid` has left `pg_stat_activity` (bounded). */
export async function waitForBackendExit(
  admin: PgDriver,
  pid: number,
  options: { readonly pollIntervalMs?: number; readonly wakeOn?: Promise<void> } = {},
): Promise<void> {
  const deadline = Date.now() + 10_000;
  const pollIntervalMs = options.pollIntervalMs ?? 5;
  let wakeFired = false;
  const wakePromise = options.wakeOn?.then(
    () => {
      wakeFired = true;
    },
    () => {
      wakeFired = true;
    },
  );
  for (;;) {
    const res = await admin.query<{ readonly n: string }>(
      "SELECT count(*)::text AS n FROM pg_catalog.pg_stat_activity WHERE pid = $1::int",
      [pid],
    );
    if (res.rows[0]?.n === "0") return;
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw new Error(`backend ${pid} did not exit`);
    const waitMs = Math.min(pollIntervalMs, remaining);
    let timer: NodeJS.Timeout | undefined;
    const timerPromise = new Promise<void>((resolve) => {
      timer = setTimeout(resolve, waitMs);
    });
    if (!wakeFired && wakePromise !== undefined) {
      await Promise.race([timerPromise, wakePromise]);
    } else {
      await timerPromise;
    }
    if (timer !== undefined) clearTimeout(timer);
  }
}

/** Terminates `pid` and waits until PostgreSQL has removed it. */
export async function terminateBackend(
  admin: PgDriver,
  context: {
    readonly backendPid: number | undefined;
    readonly upstreamLocalPort: number | undefined;
  },
): Promise<void> {
  let pid = context.backendPid;
  if (pid === undefined && context.upstreamLocalPort !== undefined) {
    // Before BackendKeyData (during authentication) datname is still NULL, so match
    // either the current database or NULL strictly on our exact local client_port.
    const res = await admin.query<{ readonly pid: string }>(
      `SELECT pid::text AS pid FROM pg_catalog.pg_stat_activity
        WHERE client_port = $1::int
          AND (datname = pg_catalog.current_database() OR datname IS NULL)
          AND client_addr IN ('127.0.0.1'::inet, '::1'::inet)`,
      [context.upstreamLocalPort],
    );
    const found = res.rows[0]?.pid;
    pid = found === undefined ? undefined : Number.parseInt(found, 10);
  }
  if (pid === undefined) throw new Error("no backend to terminate");
  const res = await admin.query<{ readonly ok: string }>(
    `SELECT pg_catalog.pg_terminate_backend(pid)::text AS ok
       FROM pg_catalog.pg_stat_activity
      WHERE pid = $1::int
        AND (
          datname = pg_catalog.current_database()
          OR (datname IS NULL AND $2::int IS NOT NULL AND client_port = $2::int)
        )
        AND ($2::int IS NULL OR client_port = $2::int)`,
    [pid, context.upstreamLocalPort ?? null],
  );
  if (res.rows[0]?.ok !== "true") throw new Error(`backend ${pid} could not be terminated`);
  await waitForBackendExit(admin, pid);
}
