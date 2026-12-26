/**
 * Core invariant: `startWireProxy` frames the PostgreSQL wire protocol exactly and
 * applies each fault at the frame it names, independent of timing: a cut after a frame
 * delivers that frame (even the startup frame sent before the upstream connect
 * completed), a cut before it delivers nothing of it, a stall stops frames that another
 * fault was still holding, a failed intercept is reported instead of passing as a cut,
 * and a split frame reaches the receiver in two reads. Runs against a fake TCP server,
 * so it needs no PostgreSQL.
 */

import { createRequire } from "node:module";
import { createConnection, createServer, type Server, type Socket } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { startWireProxy, type WireFault, type WireProxyHandle } from "../src/testing/index.js";

const parsePgConnectionString = createRequire(new URL("../../core/package.json", import.meta.url))(
  "pg-connection-string",
).parse as (url: string) => Record<string, unknown>;

function startupFrame(): Buffer {
  const body = Buffer.from("user\0wire\0database\0wire\0\0", "utf8");
  const frame = Buffer.alloc(8 + body.length);
  frame.writeInt32BE(frame.length, 0);
  frame.writeInt32BE(196608, 4);
  body.copy(frame, 8);
  return frame;
}

function typedFrame(type: string, payload: string): Buffer {
  const body = Buffer.from(payload, "utf8");
  const frame = Buffer.alloc(5 + body.length);
  frame.write(type, 0, "latin1");
  frame.writeInt32BE(4 + body.length, 1);
  body.copy(frame, 5);
  return frame;
}

const queryFrame = (sql: string): Buffer => typedFrame("Q", `${sql}\0`);

interface FakeServer {
  readonly port: number;
  /** Every chunk each accepted connection received, in order. */
  readonly reads: Buffer[][];
  readonly sockets: Socket[];
  readonly ended: Promise<void>[];
  close(): Promise<void>;
}

async function fakeServer(onConnection?: (socket: Socket) => void): Promise<FakeServer> {
  const reads: Buffer[][] = [];
  const sockets: Socket[] = [];
  const ended: Promise<void>[] = [];
  const server: Server = createServer((socket) => {
    const chunks: Buffer[] = [];
    reads.push(chunks);
    sockets.push(socket);
    socket.on("error", () => {});
    ended.push(
      new Promise<void>((resolve) => {
        socket.on("close", () => resolve());
      }),
    );
    socket.on("data", (chunk: Buffer) => chunks.push(chunk));
    socket.on("end", () => socket.end());
    onConnection?.(socket);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (address === null || typeof address === "string") throw new Error("no port");
  return {
    port: address.port,
    reads,
    sockets,
    ended,
    async close() {
      for (const s of sockets) s.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

async function connectClient(port: number): Promise<Socket> {
  const socket = createConnection({ host: "127.0.0.1", port });
  socket.on("error", () => {});
  await new Promise<void>((resolve) => socket.once("connect", () => resolve()));
  return socket;
}

const closed = (socket: Socket): Promise<void> =>
  socket.destroyed ? Promise.resolve() : new Promise((resolve) => socket.once("close", resolve));

const bytes = (chunks: readonly Buffer[] | undefined): Buffer => Buffer.concat([...(chunks ?? [])]);

describe("wire proxy", () => {
  let server: FakeServer | undefined;
  let proxy: WireProxyHandle | undefined;

  afterEach(async () => {
    await proxy?.stop();
    await server?.close();
    proxy = undefined;
    server = undefined;
  });

  it("frames startup and typed frames split across chunks and packed into one chunk", async () => {
    server = await fakeServer();
    proxy = await startWireProxy({ targetHost: "127.0.0.1", targetPort: server.port });
    const client = await connectClient(proxy.port);
    const all = Buffer.concat([startupFrame(), queryFrame("SELECT 1"), queryFrame("SELECT 2")]);
    // One byte at a time for the first frame, then the rest at once.
    for (let i = 0; i < 9; i += 1) {
      client.write(all.subarray(i, i + 1));
      await new Promise((resolve) => setTimeout(resolve, 1));
    }
    client.write(all.subarray(9));
    await expect.poll(() => proxy?.messages().length).toBe(3);
    expect(proxy.messages().map((m) => [m.direction, m.index, m.type, m.detail])).toEqual([
      ["frontend", 0, "startup", "user=wire"],
      ["frontend", 1, "Q", "SELECT 1"],
      ["frontend", 2, "Q", "SELECT 2"],
    ]);
    await expect.poll(() => bytes(server?.reads[0]).length).toBe(all.length);
    expect(bytes(server.reads[0]).equals(all)).toBe(true);
    client.destroy();
  });

  it("cut after the startup frame delivers it before the FIN, even before the upstream connect", async () => {
    server = await fakeServer();
    const fault: WireFault = {
      direction: "frontend",
      index: 0,
      action: { kind: "cut", when: "after" },
    };
    proxy = await startWireProxy({
      targetHost: "127.0.0.1",
      targetPort: server.port,
      faults: [fault],
    });
    for (let trial = 0; trial < 20; trial += 1) {
      proxy.reset([fault]);
      // Write eagerly, before this side's connect has even completed.
      const client = createConnection({ host: "127.0.0.1", port: proxy.port });
      client.on("error", () => {});
      client.write(Buffer.concat([startupFrame(), queryFrame("SELECT 1")]));
      await closed(client);
      await expect.poll(() => server?.ended.length).toBe(trial + 1);
      await server.ended[trial];
      expect(bytes(server.reads[trial]).equals(startupFrame())).toBe(true);
    }
    expect(proxy.failures()).toEqual([]);
  });

  it("cut before a frame delivers everything before it and nothing of it", async () => {
    server = await fakeServer();
    proxy = await startWireProxy({
      targetHost: "127.0.0.1",
      targetPort: server.port,
      faults: [{ direction: "frontend", index: 2, action: { kind: "cut", when: "before" } }],
    });
    const client = await connectClient(proxy.port);
    client.write(Buffer.concat([startupFrame(), queryFrame("SELECT 1"), queryFrame("SELECT 2")]));
    await closed(client);
    await expect.poll(() => server?.ended.length).toBe(1);
    await server.ended[0];
    expect(
      bytes(server.reads[0]).equals(Buffer.concat([startupFrame(), queryFrame("SELECT 1")])),
    ).toBe(true);
    expect(proxy.connections()[0]?.cutBy?.index).toBe(2);
  });

  it("a stall stops a frame that a delay was still holding in the other direction", async () => {
    server = await fakeServer((socket) => {
      socket.once("data", () => {
        // Backend frame #0 (stalled) arrives while frontend #1 is still delayed.
        socket.write(typedFrame("N", "notice\0"));
      });
    });
    proxy = await startWireProxy({
      targetHost: "127.0.0.1",
      targetPort: server.port,
      faults: [
        { direction: "frontend", index: 1, action: { kind: "delay", ms: 150 } },
        { direction: "backend", index: 0, action: { kind: "stall", when: "before" } },
      ],
    });
    const client = await connectClient(proxy.port);
    // One write: the startup goes through, SELECT 1 enters its delay right away.
    client.write(Buffer.concat([startupFrame(), queryFrame("SELECT 1")]));
    await expect.poll(() => proxy?.connections()[0]?.cutBy?.action.kind).toBe("stall");
    await new Promise((resolve) => setTimeout(resolve, 400));
    expect(bytes(server.reads[0]).equals(startupFrame())).toBe(true);
    expect(proxy.connections()[0]?.closed).toBe(false);
    expect(proxy.connections()[0]?.cutBy?.action.kind).toBe("stall");
    client.destroy();
  });

  it.each([
    [
      "its client says goodbye",
      (old: Socket) => {
        old.end(typedFrame("X", ""));
      },
    ],
    [
      "the server drops it while idle",
      (_old: Socket, upstream: Socket | undefined) => {
        upstream?.end(typedFrame("E", "SFATAL\0C57P01\0\0"));
      },
    ],
  ])("a connection from before reset() takes no number when %s", async (_how, close) => {
    server = await fakeServer((socket) => {
      socket.once("data", () => socket.write(typedFrame("Z", "I")));
    });
    proxy = await startWireProxy({ targetHost: "127.0.0.1", targetPort: server.port });
    const old = await connectClient(proxy.port);
    const ready = new Promise((resolve) => old.once("data", resolve));
    old.write(startupFrame());
    await ready;

    const fault: WireFault = {
      connection: 0,
      direction: "frontend",
      index: 1,
      action: { kind: "cut", when: "before" },
    };
    proxy.reset([fault]);
    const received: Buffer[] = [];
    old.on("data", (chunk: Buffer) => received.push(chunk));
    close(old, server.sockets[0]);
    await closed(old);
    await server.ended[0];
    // The goodbye itself still crosses the proxy.
    const goodbye = Buffer.concat([bytes(server.reads[0]), bytes(received)]);
    expect(goodbye.length).toBeGreaterThan(startupFrame().length);
    expect(proxy.messages()).toEqual([]);
    expect(proxy.connections()).toEqual([]);

    const next = await connectClient(proxy.port);
    next.write(Buffer.concat([startupFrame(), queryFrame("SELECT 1")]));
    await closed(next);
    expect(proxy.firedFaults()).toEqual([fault]);
    expect(proxy.failures()).toEqual([]);
  });

  it("a connection from before reset() takes the next number when it is used again", async () => {
    server = await fakeServer((socket) => {
      socket.on("data", () => socket.write(typedFrame("Z", "I")));
    });
    proxy = await startWireProxy({ targetHost: "127.0.0.1", targetPort: server.port });
    const old = await connectClient(proxy.port);
    const ready = new Promise((resolve) => old.once("data", resolve));
    old.write(startupFrame());
    await ready;

    const fault: WireFault = {
      direction: "backend",
      index: 0,
      action: { kind: "cut", when: "before" },
    };
    proxy.reset([fault]);
    old.write(queryFrame("SELECT 1"));
    await closed(old);
    expect(proxy.messages().map((m) => [m.connection, m.direction, m.index, m.type])).toEqual([
      [0, "frontend", 0, "Q"],
      [0, "backend", 0, "Z"],
    ]);
    expect(proxy.firedFaults()).toEqual([fault]);
  });

  it("reports an intercept that throws instead of passing it off as a cut", async () => {
    server = await fakeServer();
    proxy = await startWireProxy({
      targetHost: "127.0.0.1",
      targetPort: server.port,
      faults: [
        {
          direction: "frontend",
          index: 1,
          action: {
            kind: "intercept",
            run: async () => {
              throw new Error("kill failed");
            },
          },
        },
      ],
    });
    const client = await connectClient(proxy.port);
    client.write(Buffer.concat([startupFrame(), queryFrame("SELECT 1")]));
    await closed(client);
    const failures = proxy.failures();
    expect(failures).toHaveLength(1);
    expect(failures[0]?.error).toBeInstanceOf(Error);
    expect(String(failures[0]?.error)).toBe("Error: kill failed");
    expect(failures[0]?.fault?.index).toBe(1);
  });

  it("does not blame an intercept that ended the receiver for the frame it held", async () => {
    server = await fakeServer();
    let ran = 0;
    proxy = await startWireProxy({
      targetHost: "127.0.0.1",
      targetPort: server.port,
      faults: [
        {
          direction: "frontend",
          index: 1,
          action: {
            kind: "intercept",
            // The proxy writes the held frame before it can notice the reset.
            run: async () => {
              ran += 1;
              server?.sockets[0]?.resetAndDestroy();
            },
          },
        },
      ],
    });
    const client = await connectClient(proxy.port);
    client.write(startupFrame());
    await expect.poll(() => bytes(server?.reads[0]).length).toBe(startupFrame().length);
    client.write(queryFrame("SELECT 1"));
    await closed(client);
    expect(ran).toBe(1);
    expect(proxy.failures()).toEqual([]);
  });

  it("gives an intercept the upstream local port and reports an out-of-range split", async () => {
    let upstream: number | undefined;
    server = await fakeServer();
    proxy = await startWireProxy({
      targetHost: "127.0.0.1",
      targetPort: server.port,
      faults: [
        {
          direction: "frontend",
          index: 0,
          action: {
            kind: "intercept",
            run: async ({ upstreamLocalPort }) => {
              upstream = upstreamLocalPort;
            },
          },
        },
        { direction: "frontend", index: 1, action: { kind: "split", at: 999 } },
      ],
    });
    const client = await connectClient(proxy.port);
    client.write(Buffer.concat([startupFrame(), queryFrame("SELECT 1")]));
    await expect
      .poll(() => bytes(server?.reads[0]).length)
      .toBe(startupFrame().length + queryFrame("SELECT 1").length);
    expect(upstream).toBe(server.sockets[0]?.remotePort);
    expect(proxy.failures().map((f) => f.fault?.index)).toEqual([1]);
    client.destroy();
  });

  it("delivers a split frame in two reads", async () => {
    server = await fakeServer();
    const frame = queryFrame("SELECT 'a fairly long query text to split in two'");
    proxy = await startWireProxy({
      targetHost: "127.0.0.1",
      targetPort: server.port,
      faults: [{ direction: "frontend", index: 1, action: { kind: "split", at: 3 } }],
    });
    const client = await connectClient(proxy.port);
    client.write(startupFrame());
    await expect.poll(() => bytes(server?.reads[0]).length).toBe(startupFrame().length);
    const before = server.reads[0]?.length ?? 0;
    client.write(frame);
    await expect
      .poll(() => bytes(server?.reads[0]).length)
      .toBe(startupFrame().length + frame.length);
    const pieces = (server.reads[0] ?? []).slice(before);
    expect(pieces.length).toBe(2);
    expect(pieces[0]?.length).toBe(3);
    client.destroy();
  });

  it("reports a frame it could not deliver because the target refused the connection", async () => {
    server = await fakeServer();
    const { port } = server;
    await server.close();
    const fault: WireFault = {
      direction: "frontend",
      index: 0,
      action: { kind: "cut", when: "after" },
    };
    proxy = await startWireProxy({ targetHost: "127.0.0.1", targetPort: port, faults: [fault] });
    const client = await connectClient(proxy.port);
    client.write(startupFrame());
    await closed(client);
    expect(proxy.failures().map((f) => f.error)).toContainEqual(
      expect.objectContaining({ code: "ECONNREFUSED" }),
    );
  });

  it("reports a server that accepts TLS instead of waiting on frames it cannot read", async () => {
    server = await fakeServer((socket) => socket.once("data", () => socket.write("S")));
    proxy = await startWireProxy({ targetHost: "127.0.0.1", targetPort: server.port });
    const client = await connectClient(proxy.port);
    const sslRequest = Buffer.alloc(8);
    sslRequest.writeInt32BE(8, 0);
    sslRequest.writeInt32BE(80877103, 4);
    client.write(sslRequest);
    await closed(client);
    expect(proxy.failures().map((f) => f.error)).toEqual([
      expect.objectContaining({ code: "PGCANON_WIRE_PROXY_TLS" }),
    ]);
  });

  it("refuses a delay longer than a timer can hold, and drops a held frame's timer at the end", async () => {
    server = await fakeServer((socket) =>
      socket.once("data", () => socket.write(typedFrame("Z", "I"))),
    );
    const target = { targetHost: "127.0.0.1", targetPort: server.port };
    const delayed = (ms: number): WireFault[] => [
      { direction: "backend", index: 0, action: { kind: "delay", ms } },
    ];
    for (const ms of [2 ** 31, Number.POSITIVE_INFINITY, Number.NaN, -1]) {
      await expect(startWireProxy({ ...target, faults: delayed(ms) })).rejects.toMatchObject({
        code: "PGCANON_WIRE_PROXY_FAULT",
      });
    }
    const timers = () => process.getActiveResourcesInfo().filter((r) => r === "Timeout").length;
    proxy = await startWireProxy({ ...target, faults: delayed(2_000_000_000) });
    const client = await connectClient(proxy.port);
    const before = timers();
    client.write(startupFrame());
    await expect.poll(() => proxy?.firedFaults().length).toBe(1);
    expect(timers()).toBeGreaterThan(before);
    client.destroy();
    await expect.poll(() => proxy?.connections()[0]?.closed).toBe(true);
    await expect.poll(timers).toBeLessThanOrEqual(before);
  });

  it("reports aborted delay delivery and removes it from firedFaults (PG-J20)", async () => {
    server = await fakeServer((socket) => {
      socket.once("data", () => socket.write(typedFrame("Z", "I")));
    });
    const fault: WireFault = {
      direction: "backend",
      index: 0,
      action: { kind: "delay", ms: 500 },
    };
    proxy = await startWireProxy({
      targetHost: "127.0.0.1",
      targetPort: server.port,
      faults: [fault],
    });
    const client = await connectClient(proxy.port);
    client.write(startupFrame());
    await expect.poll(() => proxy?.firedFaults().length).toBe(1);
    await new Promise((resolve) => setTimeout(resolve, 10));
    // Close the receiver socket mid-delay.
    client.destroy();
    await expect.poll(() => proxy?.connections()[0]?.closed).toBe(true);
    await expect.poll(() => proxy?.failures().length).toBe(1);
    expect(proxy.firedFaults()).toEqual([]);
    expect(proxy.failures()[0]?.fault).toEqual(fault);
    expect(String(proxy.failures()[0]?.error)).toContain("never delivered");
  });

  it("reports aborted split delivery and removes it from firedFaults (PG-J20)", async () => {
    let resolveFirst!: () => void;
    const gotFirst = new Promise<void>((resolve) => {
      resolveFirst = resolve;
    });
    server = await fakeServer((socket) => {
      let seen = 0;
      socket.on("data", (chunk: Buffer) => {
        seen += chunk.length;
        if (seen > startupFrame().length) {
          // Drop the receiving socket right after reading the first half of the split frame.
          socket.destroy();
          resolveFirst();
        }
      });
    });
    const frame = queryFrame("SELECT 'split abort regression payload'");
    const fault: WireFault = {
      direction: "frontend",
      index: 1,
      action: { kind: "split", at: 3 },
    };
    proxy = await startWireProxy({
      targetHost: "127.0.0.1",
      targetPort: server.port,
      faults: [fault],
    });
    const client = await connectClient(proxy.port);
    client.write(startupFrame());
    await expect.poll(() => bytes(server?.reads[0]).length).toBe(startupFrame().length);
    client.write(frame);
    await gotFirst;
    await closed(client);
    await expect.poll(() => proxy?.failures().length).toBe(1);
    expect(proxy.firedFaults()).toEqual([]);
    expect(proxy.failures()[0]?.fault).toEqual(fault);
    expect(String(proxy.failures()[0]?.error)).toContain("partially delivered");
  });

  it("records only the single split fault that executed when multiple splits match (PG-J21)", async () => {
    server = await fakeServer();
    const frame = queryFrame("SELECT 'duplicate split rule payload'");
    const firstSplit: WireFault = {
      direction: "frontend",
      index: 1,
      action: { kind: "split", at: 3 },
    };
    const secondSplit: WireFault = {
      direction: "frontend",
      index: 1,
      action: { kind: "split", at: 7 },
    };
    proxy = await startWireProxy({
      targetHost: "127.0.0.1",
      targetPort: server.port,
      faults: [firstSplit, secondSplit],
    });
    const client = await connectClient(proxy.port);
    client.write(startupFrame());
    await expect.poll(() => bytes(server?.reads[0]).length).toBe(startupFrame().length);
    const before = server.reads[0]?.length ?? 0;
    client.write(frame);
    await expect
      .poll(() => bytes(server?.reads[0]).length)
      .toBe(startupFrame().length + frame.length);
    const pieces = (server.reads[0] ?? []).slice(before);
    expect(pieces.length).toBe(2);
    expect(pieces[0]?.length).toBe(3);
    expect(proxy.firedFaults()).toEqual([firstSplit]);
    expect(proxy.failures()).toEqual([]);
    client.destroy();
  });

  it("strips host/port query overrides and rejects multi-host URLs in urlFor (PG-J25)", async () => {
    server = await fakeServer();
    proxy = await startWireProxy({ targetHost: "127.0.0.1", targetPort: server.port });
    const rewritten = proxy.urlFor(
      "postgres://u:p@db:5432/app?host=realhost&port=5432&HOST=other&PORT=9999&host=dup&application_name=myapp",
    );
    const parsed = parsePgConnectionString(rewritten);
    expect(parsed["host"]).toBe(proxy.host);
    expect(parsed["port"]).toBe(String(proxy.port));
    expect(parsed["database"]).toBe("app");
    expect(parsed["user"]).toBe("u");
    expect(parsed["password"]).toBe("p");
    expect(parsed["application_name"]).toBe("myapp");

    const encodedRewritten = proxy.urlFor("postgres://u:p@db:5432/app?%68ost=evil&%70ort=9999");
    const encodedParsed = parsePgConnectionString(encodedRewritten);
    expect(encodedParsed["host"]).toBe(proxy.host);
    expect(encodedParsed["port"]).toBe(String(proxy.port));

    for (const bad of [
      "postgres://u:p@db:5432/app?host=h1,h2&port=5432",
      "postgres://u:p@db:5432/app?port=5432,5433",
      "postgres://u:p@db:5432/app?hostaddr=10.0.0.1",
      "socket:/var/run/postgresql?db=app",
      "/var/run/postgresql app",
      "http://db:5432/app",
    ]) {
      expect(() => proxy?.urlFor(bad), bad).toThrow(/PGCANON_WIRE_PROXY_URL|Wire proxy urlFor/);
    }
    expect(() => proxy?.urlFor("postgres://u:p@h1:5432,h2:5433/app")).toThrow();
  });

  it("fences pre-reset queued frames so they never match the new epoch plan (PG-W34)", async () => {
    server = await fakeServer();
    let releaseHold!: () => void;
    let enteredHold!: () => void;
    const hold = new Promise<void>((resolve) => {
      releaseHold = resolve;
    });
    const inHold = new Promise<void>((resolve) => {
      enteredHold = resolve;
    });
    proxy = await startWireProxy({
      targetHost: "127.0.0.1",
      targetPort: server.port,
      faults: [
        {
          direction: "frontend",
          index: 0,
          action: {
            kind: "intercept",
            run: async () => {
              enteredHold();
              await hold;
            },
          },
        },
      ],
    });
    const client = await connectClient(proxy.port);
    // Both frames arrive in one chunk so frame 1 is queued behind held frame 0.
    const both = Buffer.concat([startupFrame(), queryFrame("SELECT 1")]);
    client.write(both);
    await inHold;

    const newFault: WireFault = {
      connection: 0,
      direction: "frontend",
      index: 0,
      action: { kind: "cut", when: "before" },
    };
    proxy.reset([newFault]);
    releaseHold();
    await expect.poll(() => bytes(server?.reads[0]).length).toBe(both.length);
    // Frame 1 was queued before reset(): it must not enter the new epoch or trigger newFault.
    expect(proxy.messages()).toEqual([]);
    expect(proxy.connections()).toEqual([]);
    expect(proxy.firedFaults()).toEqual([]);

    // A brand-new frame sent after reset() still re-arms cleanly as c0 index 0.
    client.write(queryFrame("SELECT 2"));
    await closed(client);
    expect(proxy.firedFaults()).toEqual([newFault]);
    expect(proxy.messages().map((m) => [m.connection, m.index, m.detail])).toEqual([
      [0, 0, "SELECT 2"],
    ]);
  });

  it("quiesce awaits in-flight intercepts and never discards late rejections (PG-T3)", async () => {
    server = await fakeServer();
    let started!: () => void;
    const onStarted = new Promise<void>((resolve) => {
      started = resolve;
    });
    proxy = await startWireProxy({
      targetHost: "127.0.0.1",
      targetPort: server.port,
      faults: [
        {
          direction: "frontend",
          index: 0,
          action: {
            kind: "intercept",
            run: async () => {
              started();
              await new Promise((resolve) => setTimeout(resolve, 40));
              throw new Error("late interceptor boom");
            },
          },
        },
      ],
    });
    const client = await connectClient(proxy.port);
    client.write(startupFrame());
    await onStarted;
    expect(await proxy.quiesce(2_000)).toBe(true);
    expect(proxy.failures().map((f) => String(f.error))).toEqual(["Error: late interceptor boom"]);

    // Even if reset() runs while an intercept is still pending, its rejection is never dropped.
    let started2!: () => void;
    const onStarted2 = new Promise<void>((resolve) => {
      started2 = resolve;
    });
    let failNow!: () => void;
    const gate = new Promise<void>((resolve) => {
      failNow = resolve;
    });
    proxy.reset([
      {
        direction: "frontend",
        index: 0,
        action: {
          kind: "intercept",
          run: async () => {
            started2();
            await gate;
            throw new Error("post-reset interceptor boom");
          },
        },
      },
    ]);
    const client2 = await connectClient(proxy.port);
    client2.write(startupFrame());
    await onStarted2;
    expect(await proxy.quiesce(10)).toBe(false);
    proxy.reset([]);
    failNow();
    expect(await proxy.quiesce(2_000)).toBe(true);
    expect(proxy.failures().map((f) => String(f.error))).toEqual([
      "Error: post-reset interceptor boom",
    ]);
    client2.destroy();
  });

  it("resolves WireInterceptContext.upstreamClosed when the upstream socket ends or closes", async () => {
    for (const how of ["end", "destroy"] as const) {
      let upstreamClosedResolved = false;
      let sawClosed!: () => void;
      const onClosed = new Promise<void>((resolve) => {
        sawClosed = resolve;
      });
      let entered!: () => void;
      const onEntered = new Promise<void>((resolve) => {
        entered = resolve;
      });
      let release!: () => void;
      const hold = new Promise<void>((resolve) => {
        release = resolve;
      });
      server = await fakeServer();
      proxy = await startWireProxy({
        targetHost: "127.0.0.1",
        targetPort: server.port,
        faults: [
          {
            direction: "frontend",
            index: 0,
            action: {
              kind: "intercept",
              run: async ({ upstreamClosed }) => {
                void upstreamClosed.then(() => {
                  upstreamClosedResolved = true;
                  sawClosed();
                });
                entered();
                await hold;
              },
            },
          },
        ],
      });
      const client = await connectClient(proxy.port);
      client.write(startupFrame());
      await onEntered;
      await new Promise((resolve) => setTimeout(resolve, 15));
      expect(upstreamClosedResolved).toBe(false);
      if (how === "end") {
        server.sockets[0]?.end();
      } else {
        server.sockets[0]?.resetAndDestroy();
      }
      await onClosed;
      expect(upstreamClosedResolved).toBe(true);
      release();
      await closed(client);
      await proxy.stop();
      await server.close();
      proxy = undefined;
      server = undefined;
    }
  });
});
