/**
 * Core invariant: A test-only TCP proxy that parses PostgreSQL v3 wire frames in
 * both directions and applies faults at an exact message boundary — never on a
 * timer. Each fault names a connection ordinal, a direction, and a per-direction
 * message index, so a cut is reproducible from its coordinates alone. Bytes are
 * forwarded one whole frame at a time (or deliberately split), and the proxy
 * keeps an independent view of each connection's protocol state (backend PID,
 * last `ReadyForQuery` status, unanswered `Sync`/`Query` count) so tests can
 * check what the client library reports against what crossed the wire.
 */

import { createServer, type Server, type Socket, connect as tcpConnect } from "node:net";
import { PgCanonInvariantError } from "@pgcanon/core";

/** `frontend` = client to server, `backend` = server to client. */
export type WireDirection = "frontend" | "backend";

/** One parsed PostgreSQL protocol frame as it crossed the proxy. */
export interface WireMessage {
  /** Ordinal of the proxied connection since the proxy started or `reset()` was last called. */
  readonly connection: number;
  readonly direction: WireDirection;
  /** Zero-based index of this frame among frames in the same direction on the same connection. */
  readonly index: number;
  /**
   * One-character message type (`Q`, `P`, `B`, `E`, `S`, `C`, `Z`, ...) or, for untyped
   * frames, `startup`, `ssl-request`, `gssenc-request`, `cancel-request`, `ssl-response`.
   */
  readonly type: string;
  /** Total frame length in bytes, including the type byte. */
  readonly length: number;
  /** Short readable detail: `user` and `application_name` for a startup message, SQL head for `Query`/`Parse`, tag for `CommandComplete`, status for `ReadyForQuery`, SQLSTATE for `ErrorResponse`. */
  readonly detail?: string | undefined;
}

/**
 * How a cut closes the two sockets.
 * - `close` (default): half-close both peers with FIN after the bytes already forwarded,
 *   so the server deterministically reads everything forwarded before seeing EOF.
 * - `reset`: abort both sockets with RST, a few milliseconds after the bytes already forwarded.
 */
export type WireCutMode = "close" | "reset";

export type WireFaultAction =
  /** Close both sockets before (`before`) or right after (`after`) forwarding the matched frame. */
  | { readonly kind: "cut"; readonly when: "before" | "after"; readonly mode?: WireCutMode }
  /**
   * Forward the matched frame in two writes split at `at` bytes (default: middle), pausing
   * a few milliseconds between them so the receiver almost always reads two pieces. An
   * `at` outside `1..length-1` is reported through `failures()` and the frame goes whole.
   */
  | { readonly kind: "split"; readonly at?: number }
  /** Hold the matched frame (and everything after it in that direction) for `ms` before forwarding. */
  | { readonly kind: "delay"; readonly ms: number }
  /**
   * Stop forwarding in both directions from the matched frame on, without closing either
   * socket (a black hole). The client only notices through its own timeouts. The server
   * side is closed once the client closes its socket.
   */
  | { readonly kind: "stall"; readonly when: "before" | "after" }
  /**
   * Hold the matched frame and call `run` (for example to terminate the backend with
   * `pg_terminate_backend` and wait until it is gone), then forward the frame if its
   * receiver is still there. If `run` throws, the connection is cut and the error is
   * reported through `failures()`.
   */
  | {
      readonly kind: "intercept";
      readonly run: (context: WireInterceptContext) => Promise<void>;
    };

export interface WireFault {
  /** Connection ordinal to target (default `0`). */
  readonly connection?: number;
  readonly direction: WireDirection;
  /** Per-connection, per-direction frame index to target. */
  readonly index: number;
  readonly action: WireFaultAction;
}

export interface WireInterceptContext {
  readonly message: WireMessage;
  /**
   * Backend PID announced in `BackendKeyData`, when the frame came after it. In front of
   * PgBouncer this is PgBouncer's own key, not a PostgreSQL backend.
   */
  readonly backendPid: number | undefined;
  /**
   * Local port of the proxy's socket to the target. Against PostgreSQL itself this is the
   * backend's `pg_stat_activity.client_port`, which finds the backend before it has sent
   * `BackendKeyData` (for example during authentication).
   */
  readonly upstreamLocalPort: number | undefined;
  /**
   * Resolves once the proxy's upstream socket emits `end` or `close` (or immediately if
   * it has already ended or been destroyed). Callers still confirm backend exit via
   * `pg_stat_activity` when authoritative server-side teardown matters.
   */
  readonly upstreamClosed: Promise<void>;
}

/** Something that kept a fault (or the proxy itself) from doing what it says. */
export interface WireProxyFailure {
  readonly connection: number;
  /** The fault that failed, or `undefined` when the proxy itself failed (for example a malformed frame). */
  readonly fault: WireFault | undefined;
  readonly error: unknown;
}

/** Independent per-connection protocol view kept by the proxy. */
export interface WireConnectionState {
  readonly connection: number;
  /** Remote port of the client socket (equals the client's local port). */
  readonly clientPort: number | undefined;
  readonly backendPid: number | undefined;
  /** Last `ReadyForQuery` status forwarded to the client: `I` idle, `T` in transaction, `E` failed transaction. */
  readonly lastReadyStatus: "I" | "T" | "E" | undefined;
  /** `Sync`/`Query`/`FunctionCall` frames forwarded to the server that have no forwarded `ReadyForQuery` yet. */
  readonly unansweredSyncs: number;
  /** True once the proxy cut the connection or saw either socket close. A stall leaves it `false`; see `cutBy`. */
  readonly closed: boolean;
  /** Which fault cut or stalled the connection, if any. */
  readonly cutBy: WireFault | undefined;
}

export interface StartWireProxyOptions {
  readonly targetHost: string;
  readonly targetPort: number;
  /** Initial fault plan (default: none). */
  readonly faults?: readonly WireFault[] | undefined;
}

export interface WireProxyHandle {
  readonly host: string;
  readonly port: number;
  /** Rewrites `url`'s host and port to point at this proxy, stripping `host`/`port` query overrides. */
  urlFor(url: string): string;
  /**
   * Replaces the fault plan, restarts connection ordinals at `0`, and clears the log.
   * A connection that is still open is re-armed when it is next used: it takes the next
   * ordinal and counts frames from zero again, so pooled connections (such as PgBouncer
   * server connections) can be targeted per test. One that only closes, because its client
   * sends `Terminate` or the server drops it while idle, takes no ordinal and is not
   * logged, so a pool that closes late does not become connection `0` of the next plan.
   */
  reset(faults?: readonly WireFault[]): void;
  /** Frames recorded since the last `reset()`. */
  messages(): readonly WireMessage[];
  /** Protocol view of every connection accepted since the last `reset()`. */
  connections(): readonly WireConnectionState[];
  /** Looks up the connection whose client socket uses `clientPort` as its local port. */
  connectionByClientPort(clientPort: number): WireConnectionState | undefined;
  /**
   * Faults that matched a frame since the last `reset()`. A fault whose frame never came is
   * in neither this list nor `failures()`, so a test should check that its fault is here.
   */
  firedFaults(): readonly WireFault[];
  /** Faults that could not do what they say (and proxy errors) since the last `reset()`. */
  failures(): readonly WireProxyFailure[];
  /**
   * Waits for any in-flight async `intercept` hooks to settle (and record failures) up to
   * `timeoutMs`. Returns `true` when all settled, or `false` if the timeout expired.
   */
  quiesce(timeoutMs?: number): Promise<boolean>;
  /** Destroys every open connection (without counting as a fault). */
  destroyAll(): void;
  stop(): Promise<void>;
}

const SSL_REQUEST_CODE = 80877103;
const GSSENC_REQUEST_CODE = 80877104;
const CANCEL_REQUEST_CODE = 80877102;
const MAX_FRAME_BYTES = 1 << 30;
/** Longest delay Node's timers accept; anything above it would fire after 1 ms. */
const MAX_DELAY_MS = 2_147_483_647;
/** Pause between the two halves of a split frame (long enough for the receiver to read the first). */
const SPLIT_PAUSE_MS = 3;
/**
 * Pause between the last forwarded byte and an RST. Without it macOS drops about half of the
 * RSTs, and the client is left on a connection it believes is open; from 2 ms on none were lost.
 * It also lets the receiver read what was forwarded, which an RST would discard.
 */
const RESET_PAUSE_MS = 20;

interface MutableConnState {
  connection: number;
  clientPort: number | undefined;
  backendPid: number | undefined;
  lastReadyStatus: "I" | "T" | "E" | undefined;
  unansweredSyncs: number;
  closed: boolean;
  cutBy: WireFault | undefined;
}

function cstringAt(buf: Buffer, offset: number): string {
  const end = buf.indexOf(0, offset);
  return buf.toString("utf8", offset, end === -1 ? buf.length : end);
}

function headOf(sql: string): string {
  const flat = sql
    .replace(/\/\*[\s\S]*?\*\//g, " ")
    .replace(/\s+/g, " ")
    .trim();
  return flat.length > 48 ? `${flat.slice(0, 48)}...` : flat;
}

function errorFieldsCode(buf: Buffer): string | undefined {
  // ErrorResponse/NoticeResponse body: repeated (fieldType byte, cstring), terminated by 0.
  let offset = 5;
  while (offset < buf.length) {
    const field = buf[offset];
    if (field === undefined || field === 0) return undefined;
    const value = cstringAt(buf, offset + 1);
    if (field === 0x43 /* 'C' */) return value;
    offset += 1 + Buffer.byteLength(value, "utf8") + 1;
  }
  return undefined;
}

function startupDetail(frame: Buffer): string | undefined {
  // StartupMessage body: protocol version, then (name, value) cstring pairs ending in 0.
  const wanted = new Set(["user", "application_name"]);
  const parts: string[] = [];
  let offset = 8;
  while (offset < frame.length && frame[offset] !== 0) {
    const name = cstringAt(frame, offset);
    offset += Buffer.byteLength(name, "utf8") + 1;
    const value = cstringAt(frame, offset);
    offset += Buffer.byteLength(value, "utf8") + 1;
    if (wanted.has(name)) parts.push(`${name}=${value}`);
  }
  return parts.length > 0 ? parts.join(" ") : undefined;
}

function describeFrame(direction: WireDirection, type: string, frame: Buffer): string | undefined {
  if (direction === "frontend") {
    if (type === "startup") return startupDetail(frame);
    if (type === "Q") return headOf(cstringAt(frame, 5));
    if (type === "P") {
      const name = cstringAt(frame, 5);
      return headOf(cstringAt(frame, 5 + Buffer.byteLength(name, "utf8") + 1));
    }
    return undefined;
  }
  if (type === "C") return cstringAt(frame, 5);
  if (type === "Z") return String.fromCharCode(frame[5] ?? 0x3f);
  if (type === "E" || type === "N") return errorFieldsCode(frame);
  if (type === "ssl-response") return String.fromCharCode(frame[0] ?? 0x3f);
  return undefined;
}

/**
 * Splits a byte stream into PostgreSQL frames. The frontend stream starts with one
 * untyped frame (startup, SSL/GSS request, or cancel request); an SSL/GSS request is
 * answered by a single untyped byte on the backend stream, after which the frontend
 * sends another untyped startup frame.
 */
class FrameReader {
  private buffer: Buffer = Buffer.alloc(0);
  /** Chunks held back until the next frame is complete, so a large frame is copied once. */
  private held: Buffer[] = [];
  private heldBytes = 0;
  /** Bytes needed in `buffer` before parsing can make progress. */
  private needed = 0;
  untypedFramesExpected: number;
  singleByteResponsesExpected = 0;
  private readonly direction: WireDirection;

  constructor(direction: WireDirection) {
    this.direction = direction;
    this.untypedFramesExpected = direction === "frontend" ? 1 : 0;
  }

  push(chunk: Buffer): Array<{ readonly type: string; readonly frame: Buffer }> {
    if (this.buffer.length + this.heldBytes + chunk.length < this.needed) {
      this.held.push(chunk);
      this.heldBytes += chunk.length;
      return [];
    }
    this.buffer =
      this.buffer.length === 0 && this.held.length === 0
        ? chunk
        : Buffer.concat([this.buffer, ...this.held, chunk]);
    this.held = [];
    this.heldBytes = 0;
    this.needed = 0;
    const out: Array<{ readonly type: string; readonly frame: Buffer }> = [];
    for (;;) {
      if (this.singleByteResponsesExpected > 0) {
        if (this.buffer.length < 1) break;
        this.singleByteResponsesExpected -= 1;
        out.push({ type: "ssl-response", frame: this.buffer.subarray(0, 1) });
        this.buffer = this.buffer.subarray(1);
        continue;
      }
      if (this.untypedFramesExpected > 0) {
        if (this.buffer.length < 8) {
          this.needed = 8;
          break;
        }
        const len = this.buffer.readInt32BE(0);
        if (len < 8 || len > MAX_FRAME_BYTES) {
          throw new PgCanonInvariantError(
            "PGCANON_WIRE_PROXY_FRAME",
            `Malformed ${this.direction} untyped frame length ${len}`,
          );
        }
        if (this.buffer.length < len) {
          this.needed = len;
          break;
        }
        const code = this.buffer.readInt32BE(4);
        const frame = this.buffer.subarray(0, len);
        this.buffer = this.buffer.subarray(len);
        this.untypedFramesExpected -= 1;
        if (code === SSL_REQUEST_CODE || code === GSSENC_REQUEST_CODE) {
          // The startup frame follows the single-byte answer.
          this.untypedFramesExpected += 1;
          out.push({
            type: code === SSL_REQUEST_CODE ? "ssl-request" : "gssenc-request",
            frame,
          });
        } else if (code === CANCEL_REQUEST_CODE) {
          out.push({ type: "cancel-request", frame });
        } else {
          out.push({ type: "startup", frame });
        }
        continue;
      }
      if (this.buffer.length < 5) {
        this.needed = 5;
        break;
      }
      const len = this.buffer.readInt32BE(1);
      if (len < 4 || len > MAX_FRAME_BYTES) {
        throw new PgCanonInvariantError(
          "PGCANON_WIRE_PROXY_FRAME",
          `Malformed ${this.direction} frame length ${len}`,
        );
      }
      if (this.buffer.length < len + 1) {
        this.needed = len + 1;
        break;
      }
      const frame = this.buffer.subarray(0, len + 1);
      this.buffer = this.buffer.subarray(len + 1);
      out.push({ type: String.fromCharCode(frame[0] ?? 0), frame });
    }
    return out;
  }
}

function faultMatches(fault: WireFault, message: WireMessage): boolean {
  return (
    (fault.connection ?? 0) === message.connection &&
    fault.direction === message.direction &&
    fault.index === message.index
  );
}

function assertValidFaults(faults: readonly WireFault[]): void {
  for (const fault of faults) {
    if (!Number.isInteger(fault.index) || fault.index < 0) {
      throw new PgCanonInvariantError(
        "PGCANON_WIRE_PROXY_FAULT",
        `Wire fault index must be a non-negative integer, got ${String(fault.index)}`,
      );
    }
    if (
      fault.connection !== undefined &&
      (!Number.isInteger(fault.connection) || fault.connection < 0)
    ) {
      throw new PgCanonInvariantError(
        "PGCANON_WIRE_PROXY_FAULT",
        `Wire fault connection must be a non-negative integer, got ${String(fault.connection)}`,
      );
    }
    if (fault.direction !== "frontend" && fault.direction !== "backend") {
      throw new PgCanonInvariantError(
        "PGCANON_WIRE_PROXY_FAULT",
        `Wire fault direction must be "frontend" or "backend", got ${JSON.stringify(fault.direction)}`,
      );
    }
    if (
      fault.action.kind === "delay" &&
      !(fault.action.ms >= 0 && fault.action.ms <= MAX_DELAY_MS)
    ) {
      throw new PgCanonInvariantError(
        "PGCANON_WIRE_PROXY_FAULT",
        `Wire delay must be 0 to ${MAX_DELAY_MS} milliseconds, got ${String(fault.action.ms)}`,
      );
    }
  }
}

/**
 * Starts a test-only PostgreSQL wire proxy on an ephemeral loopback port that forwards
 * to `targetHost:targetPort` and applies `faults` at exact message boundaries.
 *
 * This is test tooling for proving how client code behaves when a real connection
 * fails between two protocol messages. It is not a production proxy: it speaks no
 * TLS. An `SSLRequest` is forwarded unchanged; if the server accepts it (`S`), the proxy
 * reports that through `failures()` and cuts the connection, since it cannot read frames
 * inside TLS.
 */
export async function startWireProxy(options: StartWireProxyOptions): Promise<WireProxyHandle> {
  const targetHost = options.targetHost;
  const targetPort = options.targetPort;
  if (!Number.isInteger(targetPort) || targetPort < 1 || targetPort > 65535) {
    throw new PgCanonInvariantError(
      "PGCANON_WIRE_PROXY_TARGET",
      `Invalid wire proxy targetPort: ${String(targetPort)}`,
    );
  }
  const listenHost = "127.0.0.1";

  let faults: readonly WireFault[] = [];
  let epoch = 0;
  let nextOrdinal = 0;
  let log: WireMessage[] = [];
  let fired: WireFault[] = [];
  let failures: WireProxyFailure[] = [];
  let states: MutableConnState[] = [];
  const liveKillers = new Set<() => void>();
  const inFlightIntercepts = new Set<Promise<void>>();

  const setFaults = (next: readonly WireFault[] | undefined): void => {
    const copy = [...(next ?? [])];
    assertValidFaults(copy);
    faults = copy;
  };
  setFaults(options.faults);

  const onConnection = (client: Socket): void => {
    let connEpoch = epoch;
    let ordinal = nextOrdinal;
    nextOrdinal += 1;
    const state: MutableConnState = {
      connection: ordinal,
      clientPort: client.remotePort,
      backendPid: undefined,
      lastReadyStatus: undefined,
      unansweredSyncs: 0,
      closed: false,
      cutBy: undefined,
    };
    states.push(state);
    client.setNoDelay(true);
    const server = tcpConnect({ host: targetHost, port: targetPort });
    server.setNoDelay(true);

    const readers = {
      frontend: new FrameReader("frontend"),
      backend: new FrameReader("backend"),
    };
    const counters = { frontend: 0, backend: 0 };
    const queues = {
      frontend: [] as Array<{
        readonly type: string;
        readonly frame: Buffer;
        readonly arrivalEpoch: number;
      }>,
      backend: [] as Array<{
        readonly type: string;
        readonly frame: Buffer;
        readonly arrivalEpoch: number;
      }>,
    };
    const pumping = { frontend: false, backend: false };
    let stalled = false;
    const peerEnded = { frontend: false, backend: false };
    let serverReady = false;
    let resolveUpstreamClosed!: () => void;
    const upstreamClosed = new Promise<void>((resolve) => {
      resolveUpstreamClosed = resolve;
    });
    // Frontend frames wait for the upstream connection, so "cut after" a frame sent before
    // the connect completed still delivers it before the FIN.
    const serverConnected = new Promise<boolean>((resolve) => {
      server.once("connect", () => {
        serverReady = true;
        resolve(true);
      });
      server.once("close", () => resolve(false));
    });
    const sleepers = new Set<() => void>();
    const sleep = (ms: number): Promise<void> =>
      new Promise<void>((resolve) => {
        const wake = (): void => {
          clearTimeout(timer);
          sleepers.delete(wake);
          resolve();
        };
        const timer = setTimeout(wake, ms);
        sleepers.add(wake);
      });
    const fail = (fault: WireFault | undefined, error: unknown): void => {
      if (connEpoch === epoch) failures.push({ connection: ordinal, fault, error });
    };

    const destinationOf = (direction: WireDirection): Socket =>
      direction === "frontend" ? server : client;

    /** Resolves to whether the bytes were handed to a socket that was still open. */
    const writeTo = async (direction: WireDirection, bytes: Buffer): Promise<boolean> => {
      if (direction === "frontend" && !serverReady && !(await serverConnected)) return false;
      const dest = destinationOf(direction);
      if (dest.destroyed || dest.writableEnded) return false;
      return new Promise<boolean>((resolve) => {
        dest.write(bytes, (error) => resolve(error === undefined || error === null));
      });
    };

    const drainAndDestroy = (socket: Socket): void => {
      // Keep reading (and discarding) until the peer closes, so our close never turns
      // into an RST that could discard bytes the peer has not read yet.
      socket.removeAllListeners("data");
      socket.on("data", () => {});
      socket.on("error", () => {});
      const timer = setTimeout(() => socket.destroy(), 5_000);
      timer.unref();
      socket.once("close", () => clearTimeout(timer));
      socket.resume();
    };

    const shutdown = (mode: WireCutMode): void => {
      if (state.closed) return;
      state.closed = true;
      queues.frontend.length = 0;
      queues.backend.length = 0;
      // A held frame is dropped now, so its timer must not keep the process alive.
      for (const wake of [...sleepers]) wake();
      if (mode === "reset") {
        setTimeout(() => {
          if (!client.destroyed) client.resetAndDestroy();
          if (server.destroyed) return;
          if (server.connecting) {
            server.destroy();
          } else {
            server.resetAndDestroy();
          }
        }, RESET_PAUSE_MS);
        return;
      }
      if (!client.destroyed) {
        client.end();
        drainAndDestroy(client);
      }
      if (!server.destroyed) {
        if (serverReady) {
          server.end();
          drainAndDestroy(server);
        } else {
          server.destroy();
        }
      }
    };
    const kill = (): void => {
      if (!client.destroyed) client.destroy();
      if (!server.destroyed) server.destroy();
      state.closed = true;
      for (const wake of [...sleepers]) wake();
    };
    liveKillers.add(kill);

    /** Numbers and logs a frame, or returns `undefined` for one outside the current plan. */
    const observe = (
      direction: WireDirection,
      type: string,
      frame: Buffer,
    ): WireMessage | undefined => {
      if (connEpoch !== epoch) {
        // Left over from before `reset()`: a goodbye, or something the server says to an idle
        // client (such as why it is closing the connection), does not put it back in use.
        const idle = state.lastReadyStatus !== undefined && state.unansweredSyncs === 0;
        if (direction === "frontend" ? type === "X" : idle) return undefined;
        // A connection that outlived `reset()` (for example a PgBouncer server connection)
        // is re-armed: it takes the next ordinal and counts frames from zero again.
        connEpoch = epoch;
        ordinal = nextOrdinal;
        nextOrdinal += 1;
        state.connection = ordinal;
        counters.frontend = 0;
        counters.backend = 0;
        states.push(state);
      }
      const message: WireMessage = {
        connection: ordinal,
        direction,
        index: counters[direction],
        type,
        length: frame.length,
        detail: describeFrame(direction, type, frame),
      };
      counters[direction] += 1;
      log.push(message);
      return message;
    };

    const noteForwarded = (direction: WireDirection, type: string, frame: Buffer): void => {
      if (direction === "frontend") {
        if (type === "S" || type === "Q" || type === "F") state.unansweredSyncs += 1;
        if (type === "ssl-request" || type === "gssenc-request") {
          readers.backend.singleByteResponsesExpected += 1;
        }
        return;
      }
      if (type === "K" && frame.length >= 9) {
        state.backendPid = frame.readInt32BE(5);
      } else if (type === "Z") {
        const status = String.fromCharCode(frame[5] ?? 0);
        if (status === "I" || status === "T" || status === "E") state.lastReadyStatus = status;
        if (state.unansweredSyncs > 0) state.unansweredSyncs -= 1;
      }
    };

    const pump = async (direction: WireDirection): Promise<void> => {
      if (pumping[direction]) return;
      pumping[direction] = true;
      try {
        const queue = queues[direction];
        while (queue.length > 0 && !state.closed && !stalled) {
          const next = queue.shift();
          if (next === undefined) break;
          // Frames queued before `reset()` belong to the previous epoch and must never
          // re-arm the connection or match the new fault plan.
          const message =
            next.arrivalEpoch !== epoch ? undefined : observe(direction, next.type, next.frame);
          if (message === undefined) {
            if (await writeTo(direction, next.frame)) {
              noteForwarded(direction, next.type, next.frame);
            }
            continue;
          }
          if (message.type === "ssl-response" && message.detail !== "N") {
            fail(
              undefined,
              new PgCanonInvariantError(
                "PGCANON_WIRE_PROXY_TLS",
                `The server answered ${JSON.stringify(message.detail)} to an encryption request, but the wire proxy cannot read frames inside TLS`,
                {
                  remediation: "Connect with sslmode=disable, or turn TLS off on the test server.",
                },
              ),
            );
            shutdown("close");
            return;
          }
          const matched = faults.filter((f) => faultMatches(f, message));
          const pushedFired: WireFault[] = [];
          const recordFired = (fault: WireFault): void => {
            fired.push(fault);
            pushedFired.push(fault);
          };
          const revokeFired = (fault: WireFault): void => {
            if (connEpoch !== epoch) return;
            const idx = fired.lastIndexOf(fault);
            if (idx !== -1) fired.splice(idx, 1);
          };
          const failAbortedDelivery = (reason: string): void => {
            for (const fault of pushedFired) {
              if (fault.action.kind === "intercept") continue;
              if (fault.action.kind === "delay" || fault.action.kind === "split") {
                revokeFired(fault);
              }
              fail(
                fault,
                new PgCanonInvariantError(
                  "PGCANON_WIRE_PROXY_FAULT",
                  `${direction} frame ${message.index} (${message.type}) ${reason}`,
                ),
              );
            }
          };
          let cutAfter: WireCutMode | undefined;
          let stallAfter = false;
          let split: number | undefined;
          for (const fault of matched) {
            const action = fault.action;
            if (action.kind === "cut") {
              recordFired(fault);
              state.cutBy = fault;
              if (action.when === "before") {
                shutdown(action.mode ?? "close");
                return;
              }
              cutAfter = action.mode ?? "close";
            } else if (action.kind === "stall") {
              recordFired(fault);
              state.cutBy = fault;
              if (action.when === "before") {
                stalled = true;
                return;
              }
              stallAfter = true;
            } else if (action.kind === "delay") {
              recordFired(fault);
              await sleep(action.ms);
              // A stall from the other direction while this frame was held stops it too.
              if (state.closed || stalled) {
                if (state.closed && !stalled) {
                  failAbortedDelivery(
                    "was never delivered: the receiving socket closed during delay",
                  );
                }
                return;
              }
            } else if (action.kind === "split") {
              const at = action.at ?? Math.floor(next.frame.length / 2);
              if (!Number.isInteger(at) || at < 1 || at >= next.frame.length) {
                fail(
                  fault,
                  new PgCanonInvariantError(
                    "PGCANON_WIRE_PROXY_FAULT",
                    `Split point ${String(at)} is outside a ${next.frame.length}-byte ${direction} frame`,
                  ),
                );
              } else if (split === undefined) {
                split = at;
                recordFired(fault);
              }
            } else {
              recordFired(fault);
              const interceptEpoch = epoch;
              let resolveIntercept!: () => void;
              const interceptTask = new Promise<void>((resolve) => {
                resolveIntercept = resolve;
              });
              inFlightIntercepts.add(interceptTask);
              try {
                // The upstream socket's port is known once it has connected.
                if (!serverReady) await serverConnected;
                await action.run({
                  message,
                  backendPid: state.backendPid,
                  upstreamLocalPort: server.localPort,
                  upstreamClosed,
                });
              } catch (error) {
                if (interceptEpoch === epoch) {
                  fail(fault, error);
                } else {
                  // Never silently discard a late interceptor rejection after reset().
                  failures.push({ connection: ordinal, fault, error });
                }
                if (connEpoch === interceptEpoch) {
                  state.cutBy = fault;
                  shutdown("close");
                }
                return;
              } finally {
                inFlightIntercepts.delete(interceptTask);
                resolveIntercept();
              }
              if (state.closed || stalled) return;
            }
          }
          let delivered: boolean;
          if (split !== undefined) {
            const firstDelivered = await writeTo(direction, next.frame.subarray(0, split));
            if (!firstDelivered) {
              delivered = false;
            } else {
              await sleep(SPLIT_PAUSE_MS);
              if (state.closed || stalled) {
                if (state.closed && !stalled) {
                  failAbortedDelivery(
                    "was only partially delivered: the receiving socket closed before the split finished",
                  );
                }
                return;
              }
              delivered = await writeTo(direction, next.frame.subarray(split));
            }
          } else {
            delivered = await writeTo(direction, next.frame);
          }
          if (delivered) {
            noteForwarded(direction, next.type, next.frame);
          } else {
            failAbortedDelivery("was never delivered: the receiving socket was already closed");
          }
          if (cutAfter !== undefined) {
            shutdown(cutAfter);
            return;
          }
          if (stallAfter) {
            stalled = true;
            return;
          }
        }
      } finally {
        pumping[direction] = false;
      }
      if (peerEnded[direction] && queues[direction].length === 0 && !stalled) {
        shutdown("close");
      }
    };

    const onData = (direction: WireDirection) => (chunk: Buffer) => {
      if (state.closed || stalled) return;
      let frames: Array<{ readonly type: string; readonly frame: Buffer }>;
      try {
        frames = readers[direction].push(chunk);
      } catch (error) {
        fail(undefined, error);
        shutdown("reset");
        return;
      }
      const arrivalEpoch = epoch;
      for (const f of frames) queues[direction].push({ ...f, arrivalEpoch });
      void pump(direction).catch((error: unknown) => {
        fail(undefined, error);
        shutdown("reset");
      });
    };

    client.on("data", onData("frontend"));
    server.on("data", onData("backend"));

    const onPeerGone = (direction: WireDirection): void => {
      if (stalled) {
        // The client cannot see a server that dies behind a black hole.
        if (direction === "backend") return;
        // A black-holed connection: once the client gives up, let the server see EOF.
        stalled = false;
        shutdown("close");
        return;
      }
      // A natural EOF: forward whatever that peer already sent, then close the other side.
      peerEnded[direction] = true;
      if (!pumping[direction] && queues[direction].length === 0) shutdown("close");
    };
    client.on("error", () => {});
    server.on("error", (error) => {
      if (!serverReady) fail(undefined, error);
    });
    client.on("end", () => onPeerGone("frontend"));
    server.on("end", () => {
      resolveUpstreamClosed();
      onPeerGone("backend");
    });
    client.on("close", () => {
      onPeerGone("frontend");
      if (server.destroyed) liveKillers.delete(kill);
    });
    server.on("close", () => {
      resolveUpstreamClosed();
      onPeerGone("backend");
      if (client.destroyed) liveKillers.delete(kill);
    });
  };

  const server: Server = createServer(onConnection);
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, listenHost, () => {
      server.off("error", reject);
      resolve();
    });
  });
  const address = server.address();
  if (address === null || typeof address === "string") {
    server.close();
    throw new PgCanonInvariantError("PGCANON_WIRE_PROXY_LISTEN", "Wire proxy failed to listen");
  }
  const port = address.port;

  const snapshot = (s: MutableConnState): WireConnectionState => ({ ...s });
  const destroyAll = (): void => {
    for (const killConn of [...liveKillers]) killConn();
  };

  return {
    host: listenHost,
    port,
    urlFor(url: string): string {
      if (url.trimStart().startsWith("/") || !url.includes("://")) {
        throw new PgCanonInvariantError(
          "PGCANON_WIRE_PROXY_URL",
          "Wire proxy urlFor() requires a postgres:// or postgresql:// URL",
        );
      }
      let parsed: URL;
      try {
        parsed = new URL(url);
      } catch {
        throw new PgCanonInvariantError(
          "PGCANON_WIRE_PROXY_URL",
          "Wire proxy urlFor() could not parse the provided PostgreSQL connection URL",
        );
      }
      if (parsed.protocol !== "postgres:" && parsed.protocol !== "postgresql:") {
        throw new PgCanonInvariantError(
          "PGCANON_WIRE_PROXY_URL",
          "Wire proxy urlFor() requires a postgres:// or postgresql:// protocol",
        );
      }
      if (parsed.hostname.length === 0 || parsed.hostname.includes(",")) {
        throw new PgCanonInvariantError(
          "PGCANON_WIRE_PROXY_URL",
          `Wire proxy urlFor() does not support empty or multi-host connection URLs`,
        );
      }
      const keysToDelete: string[] = [];
      for (const [key, value] of parsed.searchParams.entries()) {
        const lower = key.toLowerCase();
        if (lower === "hostaddr") {
          throw new PgCanonInvariantError(
            "PGCANON_WIRE_PROXY_URL",
            `Wire proxy urlFor() does not support query parameter "${key}"`,
          );
        }
        if (lower === "host" || lower === "port") {
          if (value.includes(",")) {
            throw new PgCanonInvariantError(
              "PGCANON_WIRE_PROXY_URL",
              `Wire proxy urlFor() does not support multi-host "${key}" query parameter`,
            );
          }
          keysToDelete.push(key);
        }
      }
      for (const key of keysToDelete) {
        parsed.searchParams.delete(key);
      }
      parsed.hostname = listenHost;
      parsed.port = String(port);
      return parsed.toString();
    },
    reset(next?: readonly WireFault[]): void {
      setFaults(next);
      epoch += 1;
      nextOrdinal = 0;
      log = [];
      fired = [];
      failures = [];
      states = [];
    },
    messages(): readonly WireMessage[] {
      return [...log];
    },
    connections(): readonly WireConnectionState[] {
      return states.map(snapshot);
    },
    connectionByClientPort(clientPort: number): WireConnectionState | undefined {
      const found = states.find((s) => s.clientPort === clientPort);
      return found === undefined ? undefined : snapshot(found);
    },
    firedFaults(): readonly WireFault[] {
      return [...fired];
    },
    failures(): readonly WireProxyFailure[] {
      return [...failures];
    },
    async quiesce(timeoutMs = 5_000): Promise<boolean> {
      const deadline = Date.now() + Math.max(0, timeoutMs);
      while (inFlightIntercepts.size > 0) {
        const remaining = deadline - Date.now();
        if (remaining <= 0) return false;
        let timer: NodeJS.Timeout | undefined;
        const settled = await Promise.race([
          Promise.allSettled([...inFlightIntercepts]).then(() => true),
          new Promise<boolean>((resolve) => {
            timer = setTimeout(() => resolve(false), remaining);
          }),
        ]);
        if (timer !== undefined) clearTimeout(timer);
        if (!settled) return false;
      }
      return true;
    },
    destroyAll,
    async stop(): Promise<void> {
      destroyAll();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}
