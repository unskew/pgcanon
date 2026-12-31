/**
 * Core invariant: A connection whose last statement PostgreSQL never answered (a client-side
 * `query_timeout`, a network black hole) does not go back to the pool, wherever that statement
 * ran: on a plain lease, or as the audit statement `asSystem` sends before `BEGIN`. An answered
 * error costs no connection. Also: a wire-proxy reset reaches the client every time, so a test
 * that cuts with RST cannot mistake a lost packet for a hang.
 */

import { asSystem, createPgDriver, type PgDriver, type PgLeasedConnection } from "@pgcanon/core";
import { withScope } from "@pgcanon/tx";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";
import { createWireEnv, TENANT, type WireEnv } from "./wire-faults/harness.js";

const system = asSystem("night-job", TENANT, "unanswered statement test");

const pidOf = async (db: Pick<PgDriver, "query">): Promise<string | undefined> =>
  (await db.query<{ pid: string }>("SELECT pg_catalog.pg_backend_pid()::text AS pid")).rows[0]?.pid;

describe("statements PostgreSQL never answered", () => {
  let env: WireEnv;

  beforeAll(async () => {
    const cfg = inject("pgTestConfig");
    env = await createWireEnv({
      adminUrl: cfg.adminUrl,
      templateName: cfg.templateName,
      route: "direct",
      cloneName: `pgc_unanswered_${process.pid}`,
    });
  }, 120_000);

  afterAll(async () => {
    await env?.close();
  }, 120_000);

  it("a lease is not reused after a client-side timeout, unless a later answer arrived", async () => {
    env.proxy.reset([]);
    const db = createPgDriver({
      connectionString: env.urlFor("worker"),
      max: 1,
      query_timeout: 400,
    });
    try {
      const timedOut = await db.connect();
      const first = await pidOf(timedOut);
      await expect(timedOut.query("SELECT pg_catalog.pg_sleep(3)")).rejects.toThrow(
        "Query read timeout",
      );
      timedOut.release();
      const next = await db.connect();
      const second = await pidOf(next);
      expect(second).not.toBe(first);

      // PostgreSQL answered these: an error, and a statement after one that came too late.
      await expect(next.query("SELECT 1/0")).rejects.toMatchObject({ code: "22012" });
      await expect(next.query("SELECT pg_catalog.pg_sleep(0.5)")).rejects.toThrow(
        "Query read timeout",
      );
      expect(await pidOf(next)).toBe(second);
      next.release();
      expect(await pidOf(db)).toBe(second);
    } finally {
      await db.close();
    }
  });

  it("destroys active and open transaction leases but keeps an untouched checkout reusable", async () => {
    env.proxy.reset([]);
    const db = createPgDriver({ connectionString: env.urlFor("worker"), max: 1 });
    try {
      const idle = await pidOf(db);
      (await db.connect()).release();
      expect(await pidOf(db)).toBe(idle);
      for (const mode of ["active", "open", "failed"]) {
        const conn = await db.connect();
        const pid = await pidOf(conn);
        let pending: Promise<unknown> | undefined;
        if (mode === "active") {
          pending = conn.query("SELECT pg_catalog.pg_sleep(0.1)").catch(() => {});
        } else {
          await conn.query("BEGIN");
          if (mode === "failed")
            await expect(conn.query("SELECT 1/0")).rejects.toMatchObject({ code: "22012" });
        }
        conn.release();
        await pending;
        expect(await pidOf(db)).not.toBe(pid);
      }
    } finally {
      await db.close();
    }
  });

  it("asSystem does not return a connection whose audit statement got no answer", async () => {
    const db = createPgDriver({
      connectionString: env.urlFor("worker"),
      max: 1,
      query_timeout: 400,
    });
    const run = (): Promise<unknown> =>
      withScope(db, system, { operation: "unanswered.audit" }, async (tx) => pidOf(tx));
    try {
      env.proxy.reset([]);
      expect(await run()).toMatchObject({ status: "applied" });
      const recorded = env.proxy
        .messages()
        .find((m) => m.type === "P" && m.detail?.includes("audit_id") === true);
      if (recorded === undefined) throw new Error("the audit statement was not recorded");

      // The pooled connection counts from zero after reset(), and starts with this statement.
      env.proxy.reset([
        { direction: "frontend", index: 0, action: { kind: "stall", when: "before" } },
      ]);
      await expect(run()).rejects.toThrow("Query read timeout");
      expect(env.proxy.firedFaults()).toHaveLength(1);

      // The black hole is still there for the old connection; only a new one can work.
      expect(await run()).toMatchObject({ status: "applied" });
      expect(env.proxy.connections()).toHaveLength(2);
    } finally {
      await db.close();
      env.proxy.destroyAll();
    }
  });

  it("withScope says so itself, for a driver that does not track answers", async () => {
    const released: Array<boolean | undefined> = [];
    const answering = (error: Error): PgDriver => {
      const conn: PgLeasedConnection = {
        query: () => Promise.reject(error),
        release: (destroy) => void released.push(destroy),
      };
      return { connect: async () => conn, query: conn.query, close: async () => {} };
    };
    const run = (error: Error): Promise<unknown> =>
      withScope(answering(error), system, { operation: "unanswered.port" }, async () => 1);

    await expect(run(new Error("Query read timeout"))).rejects.toThrow("Query read timeout");
    const denied = Object.assign(new Error("permission denied for schema app"), {
      severity: "ERROR",
      code: "42501",
      routine: "aclcheck_error",
    });
    await run(denied).catch(() => {});
    expect(released).toEqual([true, false]);
  });

  it("a wire-proxy reset reaches the client every time", async () => {
    const reset = async (): Promise<string> => {
      const client = new pg.Client({ connectionString: env.urlFor("worker") });
      client.on("error", () => {});
      await client.connect();
      env.proxy.reset([
        { direction: "backend", index: 0, action: { kind: "cut", when: "after", mode: "reset" } },
      ]);
      let timer: NodeJS.Timeout | undefined;
      const outcome = await Promise.race([
        client.query("SELECT 1").then(
          () => "answered",
          (error: unknown) => String((error as { readonly code?: unknown }).code),
        ),
        new Promise<string>((resolve) => {
          timer = setTimeout(() => resolve("never told"), 1_000);
        }),
      ]);
      clearTimeout(timer);
      client.connection.stream.destroy();
      return outcome;
    };
    const outcomes: string[] = [];
    for (let i = 0; i < 20; i += 1) outcomes.push(await reset());
    expect(outcomes).toEqual(Array.from({ length: 20 }, () => "ECONNRESET"));
  });
});
