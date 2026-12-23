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

import {
  fromPgPool,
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
  return {
    kind: "threw",
    commitUnknown: isPgCanonCommitUnknownError(error),
    code: isPgCanonInvariantError(error) ? error.code : code,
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
  /** Clean setup before faults are armed (uses direct, unproxied connections). */
  prepare?(ctx: TrialContext): Promise<void>;
  /** The operation under test; must not throw (normalize to `Reported`). */
  run(ctx: TrialContext): Promise<Reported>;
  /** Reads PostgreSQL's truth (directly) and returns violated rules, after the trial settled. */
  judge(ctx: TrialContext, reported: Reported): Promise<readonly string[]>;
}

export interface TrialResult {
  readonly lane: string;
  readonly route: WireRoute;
  readonly label: string;
  readonly faults: readonly WireFault[];
  readonly reported: Reported;
  readonly violations: readonly string[];
  readonly firedFaults: number;
  readonly messages?: readonly WireMessage[];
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

function hostPortOf(url: string): { readonly host: string; readonly port: number } {
  const parsed = new URL(url);
  return { host: parsed.hostname, port: Number.parseInt(parsed.port || "5432", 10) };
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
    return {
      route,
      clone,
      proxy,
      bouncer,
      admin,
      directWeb,
      directWorker,
      direct: (role) => (role === "web" ? directWeb : directWorker),
      urlFor: faultyUrl,
      close: closeAll,
    };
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
  releasesDestroyed = 0;

  constructor(private readonly proxy: WireProxyHandle | undefined) {}

  attach(pool: pg.Pool): void {
    pool.on("connect", (client) => {
      const view: ClientWireView = { lastReady: undefined, port: undefined };
      const internals = client as unknown as {
        readonly connection?: {
          readonly stream?: { readonly localPort?: number };
          on(event: string, listener: (msg: { readonly status?: string }) => void): void;
        };
      };
      view.port = internals.connection?.stream?.localPort;
      view.lastReady = "I";
      internals.connection?.on("readyForQuery", (msg) => {
        view.lastReady = msg.status;
      });
      this.views.set(client, view);
    });
    pool.on("release", (err: unknown, client: pg.PoolClient) => {
      if (err) {
        this.releasesDestroyed += 1;
        return;
      }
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
      if (internals._activeQuery != null || (internals._queryQueue?.length ?? 0) > 0) {
        this.violations.push("connection returned to the pool with a query in flight");
      }
      if (this.proxy !== undefined && view?.port !== undefined) {
        const wire: WireConnectionState | undefined = this.proxy.connectionByClientPort(view.port);
        if (wire !== undefined && (wire.lastReadyStatus !== "I" || wire.unansweredSyncs > 0)) {
          this.violations.push(
            `connection returned to the pool while the wire shows status ${String(wire.lastReadyStatus)} with ${wire.unansweredSyncs} unanswered Sync/Query`,
          );
        }
      }
    });
  }
}

const TRIAL_DEADLINE_MS = 45_000;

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

let trialCounter = 0;

/** Runs `lane` once under `faults` and returns its evidence. */
export async function runTrial(
  env: WireEnv,
  lane: Lane,
  faults: readonly WireFault[],
  label: string,
  options: { readonly keepMessages?: boolean } = {},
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
      });
      pool.on("error", () => {});
      audit.attach(pool);
      pools.push(pool);
      return fromPgPool(pool);
    },
  };
  await lane.prepare?.(ctx);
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

  const wireConnections = env.proxy.connections();
  const firedFaults = env.proxy.firedFaults().length;
  const messages = options.keepMessages === true ? env.proxy.messages() : undefined;
  await Promise.allSettled(pools.map((pool) => pool.end()));
  if (env.route !== "bouncer-server") env.proxy.destroyAll();
  const pids = wireConnections
    .map((c) => c.backendPid)
    .filter((pid): pid is number => pid !== undefined);
  const settleProblem = await waitUntilSettled(env, pids);
  env.proxy.reset([]);

  const violations: string[] = [...audit.violations];
  if (reported.kind === "hung") violations.push("operation did not finish (hung)");
  if (settleProblem !== undefined) violations.push(settleProblem);
  violations.push(...(await lane.judge(ctx, reported)));
  return {
    lane: lane.name,
    route: env.route,
    label,
    faults,
    reported,
    violations,
    firedFaults,
    ...(violations.length > 0 || messages !== undefined
      ? { messages: messages ?? env.proxy.messages() }
      : {}),
  };
}

/** Records one fault-free run and returns the frames seen per connection and direction. */
export async function recordLane(
  env: WireEnv,
  lane: Lane,
  faults: readonly WireFault[] = [],
): Promise<{ readonly result: TrialResult; readonly messages: readonly WireMessage[] }> {
  const result = await runTrial(env, lane, faults, "record", { keepMessages: true });
  return { result, messages: result.messages ?? [] };
}

export type CutKind = "before" | "after";

/** Every single-cut plan on `connection` derived from a recorded run. */
export function singleCutPlans(
  messages: readonly WireMessage[],
  connection: number,
  options: {
    readonly mode?: "close" | "reset";
    readonly whens?: readonly CutKind[];
    readonly prefix?: readonly WireFault[];
  } = {},
): Array<{ readonly label: string; readonly faults: readonly WireFault[] }> {
  const plans: Array<{ readonly label: string; readonly faults: readonly WireFault[] }> = [];
  for (const m of messages) {
    if (m.connection !== connection) continue;
    for (const when of options.whens ?? (["before", "after"] as const)) {
      const action: WireFaultAction = {
        kind: "cut",
        when,
        ...(options.mode !== undefined ? { mode: options.mode } : {}),
      };
      plans.push({
        label: `c${connection} ${m.direction}#${m.index} ${m.type}${m.detail !== undefined ? `(${m.detail})` : ""} cut-${when}${options.mode === "reset" ? "-rst" : ""}`,
        faults: [
          ...(options.prefix ?? []),
          { connection, direction: m.direction, index: m.index, action },
        ],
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
export async function waitForBackendExit(admin: PgDriver, pid: number): Promise<void> {
  const deadline = Date.now() + 10_000;
  for (;;) {
    const res = await admin.query<{ readonly n: string }>(
      "SELECT count(*)::text AS n FROM pg_catalog.pg_stat_activity WHERE pid = $1::int",
      [pid],
    );
    if (res.rows[0]?.n === "0") return;
    if (Date.now() > deadline) throw new Error(`backend ${pid} did not exit`);
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

/** Terminates `pid` and waits until PostgreSQL has removed it. */
export async function terminateBackend(admin: PgDriver, pid: number | undefined): Promise<void> {
  if (pid === undefined) throw new Error("no backend pid to terminate");
  await admin.query("SELECT pg_catalog.pg_terminate_backend($1::int)", [pid]);
  await waitForBackendExit(admin, pid);
}
