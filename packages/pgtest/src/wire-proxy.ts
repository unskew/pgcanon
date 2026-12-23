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
  /** Short readable detail: SQL head for `Query`/`Parse`, tag for `CommandComplete`, status for `ReadyForQuery`, SQLSTATE for `ErrorResponse`. */
  readonly detail?: string | undefined;
}

/**
 * How a cut closes the two sockets.
 * - `close` (default): half-close both peers with FIN after the bytes already forwarded,
 *   so the server deterministically reads everything forwarded before seeing EOF.
 * - `reset`: abort both sockets with RST; the server may discard bytes it has not read yet.
 */
export type WireCutMode = "close" | "reset";

export type WireFaultAction =
  /** Close both sockets before (`before`) or right after (`after`) forwarding the matched frame. */
  | { readonly kind: "cut"; readonly when: "before" | "after"; readonly mode?: WireCutMode }
  /** Forward the matched frame in two writes split at `at` bytes (default: middle), yielding between them. */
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
   * `pg_terminate_backend` and wait until it is gone). Afterwards the frame is forwarded
   * (`then: "forward"`, the default) or the connection is cut before it.
   */
  | {
      readonly kind: "intercept";
      readonly run: (context: WireInterceptContext) => Promise<void>;
      readonly then?: "forward" | "cut";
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
  /** Backend PID announced in `BackendKeyData`, when the frame came after it. */
  readonly backendPid: number | undefined;
}

/** Independent per-connection protocol view kept by the proxy. */
export interface WireConnectionState {
  readonly connection: number;
  /** Remote port of the client socket (equals the client's local port). */
  readonly clientPort: number | undefined;
  readonly backendPid: number | undefined;
  /** Last `ReadyForQuery` status forwarded to the client: `I` idle, `T` in transaction, `E` failed transaction. */
  readonly lastReadyStatus: "I" | "T" | "E" | undefined;
  /** `Sync`/`Query` frames forwarded to the server that have no forwarded `ReadyForQuery` yet. */
  readonly unansweredSyncs: number;
  /** True once the proxy cut, stalled, or saw either socket close. */
  readonly closed: boolean;
  /** Which fault ended the connection, if any. */
  readonly cutBy: WireFault | undefined;
}

export interface StartWireProxyOptions {
  readonly targetHost: string;
  readonly targetPort: number;
  /** Loopback interface to listen on (default `127.0.0.1`). */
  readonly listenHost?: string | undefined;
  /** Initial fault plan (default: none). */
  readonly faults?: readonly WireFault[] | undefined;
  /** Keep a log of every frame (default `true`). */
  readonly record?: boolean | undefined;
}

export interface WireProxyHandle {
  readonly host: string;
  readonly port: number;
  /** Rewrites `url`'s host and port to point at this proxy. */
  urlFor(url: string): string;
  /**
   * Replaces the fault plan, restarts connection ordinals at `0`, and clears the log.
   * A connection that is still open is re-armed when it next carries a frame: it takes
   * the next ordinal and counts frames from zero again, so pooled connections (such as
   * PgBouncer server connections) can be targeted per test.
   */
  reset(faults?: readonly WireFault[]): void;
  /** Frames recorded since the last `reset()`. */
  messages(): readonly WireMessage[];
  /** Protocol view of every connection accepted since the last `reset()`. */
  connections(): readonly WireConnectionState[];
  /** Looks up the connection whose client socket uses `clientPort` as its local port. */
  connectionByClientPort(clientPort: number): WireConnectionState | undefined;
  /** Faults that matched a frame since the last `reset()`. */
  firedFaults(): readonly WireFault[];
  /** Destroys every open connection (without counting as a fault). */
  destroyAll(): void;
  stop(): Promise<void>;
}

const SSL_REQUEST_CODE = 80877103;
const GSSENC_REQUEST_CODE = 80877104;
const CANCEL_REQUEST_CODE = 80877102;
const MAX_FRAME_BYTES = 1 << 30;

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

function describeFrame(direction: WireDirection, type: string, frame: Buffer): string | undefined {
  if (direction === "frontend") {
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
  untypedFramesExpected: number;
  singleByteResponsesExpected = 0;

  constructor(private readonly direction: WireDirection) {
    this.untypedFramesExpected = direction === "frontend" ? 1 : 0;
  }

  push(chunk: Buffer): Array<{ readonly type: string; readonly frame: Buffer }> {
    this.buffer = this.buffer.length === 0 ? chunk : Buffer.concat([this.buffer, chunk]);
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
        if (this.buffer.length < 8) break;
        const len = this.buffer.readInt32BE(0);
        if (len < 8 || len > MAX_FRAME_BYTES) {
          throw new PgCanonInvariantError(
            "PGCANON_WIRE_PROXY_FRAME",
            `Malformed ${this.direction} untyped frame length ${len}`,
          );
        }
        if (this.buffer.length < len) break;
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
      if (this.buffer.length < 5) break;
      const len = this.buffer.readInt32BE(1);
      if (len < 4 || len > MAX_FRAME_BYTES) {
        throw new PgCanonInvariantError(
          "PGCANON_WIRE_PROXY_FRAME",
          `Malformed ${this.direction} frame length ${len}`,
        );
      }
      if (this.buffer.length < len + 1) break;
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
      (!Number.isFinite(fault.action.ms) || fault.action.ms < 0)
    ) {
      throw new PgCanonInvariantError(
        "PGCANON_WIRE_PROXY_FAULT",
        `Wire delay must be a non-negative number of milliseconds, got ${String(fault.action.ms)}`,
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
 * TLS (an `SSLRequest` is forwarded unchanged and the server is expected to answer `N`).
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
  const listenHost = options.listenHost ?? "127.0.0.1";
  const record = options.record !== false;

  let faults: readonly WireFault[] = [];
  let epoch = 0;
  let nextOrdinal = 0;
  let log: WireMessage[] = [];
  let fired: WireFault[] = [];
  let states: MutableConnState[] = [];
  const liveSockets = new Set<Socket>();
  const liveKillers = new Set<() => void>();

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
    liveSockets.add(client);
    liveSockets.add(server);

    const readers = {
      frontend: new FrameReader("frontend"),
      backend: new FrameReader("backend"),
    };
    const counters = { frontend: 0, backend: 0 };
    const queues = {
      frontend: [] as Array<{ readonly type: string; readonly frame: Buffer }>,
      backend: [] as Array<{ readonly type: string; readonly frame: Buffer }>,
    };
    const pumping = { frontend: false, backend: false };
    let stalled = false;
    let shutdownStarted = false;
    const peerEnded = { frontend: false, backend: false };
    let serverReady = false;
    const pendingToServer: Buffer[] = [];

    const destinationOf = (direction: WireDirection): Socket =>
      direction === "frontend" ? server : client;

    const writeTo = (direction: WireDirection, bytes: Buffer): Promise<void> => {
      if (direction === "frontend" && !serverReady) {
        pendingToServer.push(bytes);
        return Promise.resolve();
      }
      const dest = destinationOf(direction);
      if (dest.destroyed || dest.writableEnded) return Promise.resolve();
      return new Promise<void>((resolve) => {
        dest.write(bytes, () => resolve());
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
      if (shutdownStarted) return;
      shutdownStarted = true;
      state.closed = true;
      queues.frontend.length = 0;
      queues.backend.length = 0;
      if (mode === "reset") {
        client.resetAndDestroy();
        if (server.connecting) {
          server.destroy();
        } else {
          server.resetAndDestroy();
        }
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
    };
    liveKillers.add(kill);

    const observe = (direction: WireDirection, type: string, frame: Buffer): WireMessage => {
      if (connEpoch !== epoch) {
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
      if (record && connEpoch === epoch) log.push(message);
      return message;
    };

    const noteForwarded = (direction: WireDirection, type: string, frame: Buffer): void => {
      if (direction === "frontend") {
        if (type === "S" || type === "Q") state.unansweredSyncs += 1;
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
          const message = observe(direction, next.type, next.frame);
          const matched = connEpoch === epoch ? faults.filter((f) => faultMatches(f, message)) : [];
          let cutAfter: WireCutMode | undefined;
          let stallAfter = false;
          let split: number | undefined;
          for (const fault of matched) {
            fired.push(fault);
            const action = fault.action;
            if (action.kind === "cut") {
              state.cutBy = fault;
              if (action.when === "before") {
                shutdown(action.mode ?? "close");
                return;
              }
              cutAfter = action.mode ?? "close";
            } else if (action.kind === "stall") {
              state.cutBy = fault;
              if (action.when === "before") {
                stalled = true;
                return;
              }
              stallAfter = true;
            } else if (action.kind === "delay") {
              await new Promise((resolve) => setTimeout(resolve, action.ms));
              if (state.closed) return;
            } else if (action.kind === "split") {
              split = action.at ?? Math.max(1, Math.floor(next.frame.length / 2));
            } else {
              await action.run({ message, backendPid: state.backendPid });
              if (action.then === "cut") {
                state.cutBy = fault;
                shutdown("close");
                return;
              }
              if (state.closed) return;
            }
          }
          if (split !== undefined && split > 0 && split < next.frame.length) {
            await writeTo(direction, next.frame.subarray(0, split));
            await new Promise((resolve) => setImmediate(resolve));
            if (state.closed) return;
            await writeTo(direction, next.frame.subarray(split));
          } else {
            await writeTo(direction, next.frame);
          }
          noteForwarded(direction, next.type, next.frame);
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
      } catch {
        shutdown("reset");
        return;
      }
      for (const f of frames) queues[direction].push(f);
      void pump(direction).catch(() => shutdown("reset"));
    };

    client.on("data", onData("frontend"));
    server.on("data", onData("backend"));
    server.once("connect", () => {
      serverReady = true;
      for (const bytes of pendingToServer.splice(0)) {
        if (!server.destroyed) server.write(bytes);
      }
    });

    const onPeerGone = (direction: WireDirection): void => {
      if (stalled) {
        // The client cannot see a server that dies behind a black hole.
        if (direction === "backend") return;
        // A black-holed connection: once the client gives up, let the server see EOF.
        stalled = false;
        state.closed = true;
        if (!server.destroyed) {
          if (serverReady) {
            server.end();
            drainAndDestroy(server);
          } else {
            server.destroy();
          }
        }
        if (!client.destroyed) client.destroy();
        return;
      }
      // A natural EOF: forward whatever that peer already sent, then close the other side.
      peerEnded[direction] = true;
      if (!pumping[direction] && queues[direction].length === 0) shutdown("close");
    };
    client.on("error", () => {});
    server.on("error", () => {});
    client.on("end", () => onPeerGone("frontend"));
    server.on("end", () => onPeerGone("backend"));
    client.on("close", () => {
      liveSockets.delete(client);
      onPeerGone("frontend");
      if (server.destroyed) liveKillers.delete(kill);
    });
    server.on("close", () => {
      liveSockets.delete(server);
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

  return {
    host: listenHost,
    port,
    urlFor(url: string): string {
      const parsed = new URL(url);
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
    destroyAll(): void {
      for (const killConn of [...liveKillers]) killConn();
      for (const socket of [...liveSockets]) socket.destroy();
    },
    async stop(): Promise<void> {
      for (const killConn of [...liveKillers]) killConn();
      for (const socket of [...liveSockets]) socket.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}
