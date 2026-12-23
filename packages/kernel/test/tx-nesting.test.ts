/**
 * Core invariant: Verifies on cloned PostgreSQL 18 databases that a `withScope`
 * callback cannot open a second transaction by accident (`withScope`,
 * `claimQueueBatch`, standalone `completeQueueItem`), that `independentTransaction`
 * opts in explicitly, and that `tx.savepoint(...)` undoes exactly its own writes
 * and never lets a half-undone transaction commit.
 */

import {
  asTenant,
  asWorker,
  claimQueueBatch,
  codecs,
  completeQueueItem,
  createPgDriver,
  createTxRunner,
  defineQueue,
  isPgCanonInvariantError,
  nullableField,
  type PgDriver,
  type ScopedTxQueryContext,
  withScope,
} from "@pgcanon/tx";
import { afterAll, beforeAll, beforeEach, describe, expect, inject, it } from "vitest";
import {
  type ClonedDatabaseHandle,
  cloneTemplateDatabase,
  startWireProxy,
  type WireMessage,
} from "../src/testing/index.js";

declare module "vitest" {
  export interface ProvidedContext {
    pgTestConfig: {
      readonly adminUrl: string;
      readonly templateName: string;
      readonly serverVersion: string;
      readonly serverVersionNum: number;
    };
  }
}

const TENANT = "01950000-0000-7000-8000-000000000a01";
const OWNER = "01950000-0000-7000-8000-000000000a11";
const scope = asTenant(TENANT, OWNER);

const queue = defineQueue({
  table: "jobs",
  primaryKey: ["id"],
  columns: {
    id: codecs.uuid,
    status: codecs.text,
    attempts: codecs.integer,
    lease_epoch: nullableField(codecs.uuid),
    available_at: codecs.timestamptz,
    delivered_at: nullableField(codecs.timestamptz),
    updated_at: codecs.timestamptz,
  },
});

async function codeOf(work: Promise<unknown>): Promise<string> {
  try {
    await work;
    return "resolved";
  } catch (error) {
    return isPgCanonInvariantError(error) ? error.code : `unexpected: ${String(error)}`;
  }
}

describe("nested transactions and tx.savepoint", () => {
  let clone: ClonedDatabaseHandle;
  let web: PgDriver;
  let singleConn: PgDriver;
  let worker: PgDriver;
  let migrator: PgDriver;

  const insertBatch = (tx: Pick<ScopedTxQueryContext, "query">, code: string) =>
    tx.query(
      "INSERT INTO public.export_batches (tenant_id, id, batch_code, created_by) VALUES ($1::uuid, pg_catalog.uuidv7(), $2::text, $3::uuid)",
      [TENANT, code, OWNER],
    );
  const committed = async (): Promise<readonly string[]> => {
    const res = await migrator.query<{ readonly batch_code: string }>(
      "SELECT batch_code FROM public.export_batches ORDER BY batch_code",
    );
    return res.rows.map((r) => r.batch_code);
  };

  beforeAll(async () => {
    const cfg = inject("pgTestConfig");
    clone = await cloneTemplateDatabase(
      {
        adminUrl: cfg.adminUrl,
        templateName: cfg.templateName,
        connectRoles: ["migrator", "app_web", "app_worker"],
      },
      `pgc_nesting_${process.pid}`,
    );
    const webUrl = clone.urlFor("app_web", "pgcanon_app_web");
    web = createPgDriver({ connectionString: webUrl, max: 4 });
    singleConn = createPgDriver({ connectionString: webUrl, max: 1 });
    worker = createPgDriver({
      connectionString: clone.urlFor("app_worker", "pgcanon_app_worker"),
      max: 2,
    });
    migrator = createPgDriver({
      connectionString: clone.urlFor("migrator", "pgcanon_migrator"),
      max: 2,
    });
    const conn = await migrator.connect();
    try {
      await conn.query("BEGIN");
      await conn.query("SET CONSTRAINTS public.tenants_last_owner DEFERRED");
      await conn.query(
        "INSERT INTO public.users (id, email, name) VALUES ($1::uuid, 'owner@example.com', 'Owner')",
        [OWNER],
      );
      await conn.query(
        "INSERT INTO public.tenants (id, name, created_by) VALUES ($1::uuid, 'Tenant', $2::uuid)",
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
  });

  beforeEach(async () => {
    await migrator.query("DELETE FROM public.export_batches");
  });

  afterAll(async () => {
    await Promise.allSettled([web.close(), singleConn.close(), worker.close(), migrator.close()]);
    await clone.drop();
  });

  it("rejects withScope inside a withScope callback and rolls the outer operation back", async () => {
    const runner = createTxRunner(web);
    for (const [label, driver] of [
      ["same pool", web],
      ["other pool", worker],
    ] as const) {
      const code = await codeOf(
        runner.withScope(scope, { operation: "nest.outer" }, async (tx) => {
          await insertBatch(tx, "OUTER");
          await withScope(driver, scope, { operation: "nest.inner" }, (inner) =>
            insertBatch(inner, "INNER"),
          );
        }),
      );
      expect(code, label).toBe("PGCANON_NESTED_TRANSACTION");
      expect(await committed(), label).toEqual([]);
    }
  });

  it("names both operations and the fix in the error", async () => {
    let caught: unknown;
    const res = await withScope(web, scope, { operation: "nest.outer" }, async (tx) => {
      await insertBatch(tx, "OUTER");
      caught = await withScope(web, scope, { operation: "nest.inner" }, async () => 1).catch(
        (error: unknown) => error,
      );
    });
    expect(res.status).toBe("applied");
    expect(await committed()).toEqual(["OUTER"]);
    expect(isPgCanonInvariantError(caught)).toBe(true);
    if (isPgCanonInvariantError(caught)) {
      expect(caught.message).toContain('withScope("nest.inner")');
      expect(caught.message).toContain('withScope("nest.outer")');
      expect(caught.remediation).toContain("tx.savepoint");
      expect(caught.remediation).toContain("independentTransaction: true");
    }
  });

  it("fails immediately instead of hanging when the pool has one connection", async () => {
    const startedAt = Date.now();
    const code = await codeOf(
      withScope(singleConn, scope, { operation: "nest.outer" }, () =>
        withScope(singleConn, scope, { operation: "nest.inner" }, async () => 1),
      ),
    );
    expect(code).toBe("PGCANON_NESTED_TRANSACTION");
    expect(Date.now() - startedAt).toBeLessThan(2_000);
    // The connection went back to the pool clean.
    const after = await withScope(singleConn, scope, { operation: "nest.after" }, async () => 1);
    expect(after.status).toBe("applied");
  });

  it("rejects standalone queue transactions inside a callback before taking a connection", async () => {
    let connects = 0;
    const countingDriver: PgDriver = {
      ...worker,
      async connect() {
        connects += 1;
        throw new Error("connected");
      },
    };
    const workerScope = asWorker("nest-worker");
    const claimOptions = { scope: workerScope, limit: 1, leaseSeconds: 30 };
    const key = { id: "01950000-0000-7000-8000-0000000000f1" };
    const completeOptions = {
      scope: workerScope,
      key,
      expectedLeaseEpoch: "01950000-0000-7000-8000-0000000000f2",
      outcome: "delivered",
    } as const;
    const runner = createTxRunner(countingDriver);
    const codes: string[] = [];
    await withScope(web, scope, { operation: "nest.outer" }, async (tx) => {
      codes.push(await codeOf(claimQueueBatch(countingDriver, queue, claimOptions)));
      codes.push(await codeOf(completeQueueItem(countingDriver, queue, completeOptions)));
      codes.push(await codeOf(runner.claimQueueBatch(queue, claimOptions)));
      codes.push(await codeOf(runner.completeQueueItem(queue, completeOptions)));
      expect(connects).toBe(0);
      for (const work of [
        runner.claimQueueBatch(queue, { ...claimOptions, independentTransaction: true }),
        runner.completeQueueItem(queue, { ...completeOptions, independentTransaction: true }),
      ]) {
        await expect(work).rejects.toThrow("connected");
      }
      expect(connects).toBe(2);
      // An in-transaction completion is part of the outer transaction by definition.
      const inTx = { key, expectedLeaseEpoch: completeOptions.expectedLeaseEpoch };
      const badOptions = { ...inTx, outcome: "delivered", independentTransaction: true } as const;
      expect(await codeOf(completeQueueItem(tx, queue, badOptions as never))).toBe(
        "PGCANON_INVALID_QUEUE_OPTIONS",
      );
    });
    expect(codes).toEqual(Array(4).fill("PGCANON_NESTED_TRANSACTION"));
  });

  it("commits an independentTransaction on its own and still guards everything inside it", async () => {
    const runner = createTxRunner(web);
    const innermost: string[] = [];
    const res = await runner.withScope(
      scope,
      { operation: "nest.outer", guards: ["NOPE"] },
      async (tx) => {
        await insertBatch(tx, "OUTER");
        const inner = await runner.withScope(
          scope,
          { operation: "nest.audit", independentTransaction: true },
          async (audit) => {
            innermost.push(
              await codeOf(withScope(web, scope, { operation: "nest.deep" }, async () => 1)),
            );
            // Each transaction tracks its own savepoints.
            await audit.savepoint(() => insertBatch(audit, "AUDIT"));
          },
        );
        expect(inner.status).toBe("applied");
        innermost.push(
          await codeOf(withScope(web, scope, { operation: "nest.later" }, async () => 1)),
        );
        return tx.reject("NOPE");
      },
    );
    expect(res.status).toBe("rejected");
    expect(innermost).toEqual(["PGCANON_NESTED_TRANSACTION", "PGCANON_NESTED_TRANSACTION"]);
    expect(await committed()).toEqual(["AUDIT"]);
  });

  it("does not block siblings, or detached work that starts after the callback ended", async () => {
    let release!: () => void;
    const outerDone = new Promise<void>((resolve) => {
      release = resolve;
    });
    let detached: Promise<string> | undefined;
    const siblings = await Promise.all(
      ["A", "B"].map((code) =>
        withScope(web, scope, { operation: "nest.sibling" }, async (tx) => {
          await insertBatch(tx, code);
          detached ??= outerDone.then(async () => {
            const late = await withScope(web, scope, { operation: "nest.detached" }, (t) =>
              insertBatch(t, "DETACHED"),
            );
            return late.status;
          });
        }),
      ),
    );
    expect(siblings.map((r) => r.status)).toEqual(["applied", "applied"]);
    release();
    expect(await detached).toBe("applied");
    expect(await committed()).toEqual(["A", "B", "DETACHED"]);
  });

  it("undoes only the failed savepoint's writes, at any depth, and keeps the transaction usable", async () => {
    const res = await withScope(web, scope, { operation: "sp.partial" }, async (tx) => {
      await insertBatch(tx, "OUTER");
      const kept = await tx.savepoint(async () => {
        await insertBatch(tx, "KEPT");
        const sqlState = await tx
          .savepoint(async () => {
            await insertBatch(tx, "UNDONE");
            await insertBatch(tx, "OUTER"); // unique violation aborts the savepoint
          })
          .then(
            () => "resolved",
            (error: { readonly code?: string }) => error.code,
          );
        await insertBatch(tx, "KEPT-AFTER");
        return sqlState;
      });
      const thrown = new Error("domain failure");
      const caught = await tx
        .savepoint(async () => {
          await insertBatch(tx, "UNDONE-TOO");
          throw thrown;
        })
        .catch((error: unknown) => error);
      expect(caught).toBe(thrown);
      return kept;
    });
    expect(res.status === "applied" && res.value).toBe("23505");
    expect(await committed()).toEqual(["KEPT", "KEPT-AFTER", "OUTER"]);
  });

  it("rejects using tx outside a savepoint that is still open", async () => {
    const seen: string[] = [];
    const code = await codeOf(
      withScope(web, scope, { operation: "sp.concurrent" }, async (tx) => {
        const results = await Promise.all([
          codeOf(tx.savepoint(() => insertBatch(tx, "IN-SAVEPOINT"))),
          codeOf(tx.query("SELECT 1")),
          codeOf(tx.pgClient.query("SELECT 1")),
          codeOf(tx.savepoint(async () => 1)),
        ]);
        seen.push(...results);
        await insertBatch(tx, "AFTER");
      }),
    );
    expect(seen).toEqual([
      "resolved",
      "PGCANON_CONCURRENT_SAVEPOINT",
      "PGCANON_CONCURRENT_SAVEPOINT",
      "PGCANON_CONCURRENT_SAVEPOINT",
    ]);
    expect(code).toBe("resolved");
    expect(await committed()).toEqual(["AFTER", "IN-SAVEPOINT"]);
  });

  it("never commits when a savepoint could not be rolled back, even if the error is caught", async () => {
    const boom = new Error("boom");
    const outcome = await withScope(web, scope, { operation: "sp.broken" }, async (tx) => {
      await tx
        .savepoint(async () => {
          await insertBatch(tx, "STRANDED");
          await tx.query("RELEASE SAVEPOINT pgcanon_sp_1");
          throw boom;
        })
        .catch(() => {});
    }).catch((error: unknown) => error);
    expect(outcome).toBe(boom);
    expect(await committed()).toEqual([]);

    // A child savepoint left unawaited is still open when its parent tries to release.
    const leaked = await codeOf(
      withScope(web, scope, { operation: "sp.leaked" }, async (tx) => {
        await tx
          .savepoint(async () => {
            await insertBatch(tx, "PARENT");
            void tx.savepoint(() => insertBatch(tx, "CHILD")).catch(() => {});
          })
          .catch(() => {});
      }),
    );
    expect(leaked).not.toBe("resolved");
    expect(await committed()).toEqual([]);
  });

  it("keeps tx.reject, onConstraint, and connection-loss results identical inside a savepoint", async () => {
    const rejected = await withScope(
      web,
      scope,
      { operation: "sp.reject", guards: ["NOPE"] },
      async (tx) => {
        await insertBatch(tx, "OUTER");
        await tx.savepoint(async () => tx.reject("NOPE")).catch(() => {});
      },
    );
    expect(rejected).toMatchObject({
      status: "rejected",
      reason: { kind: "GuardFailed", guard: "NOPE" },
    });

    const reasons: unknown[] = [];
    for (const inSavepoint of [false, true]) {
      const run = (operation: string, sql: string, setup = "SELECT 1") =>
        withScope(web, scope, { operation, maxRetries: 0 }, async (tx) => {
          await tx.query(setup);
          const work = () => tx.query(sql);
          await (inSavepoint ? tx.savepoint(work) : work());
        });
      const timedOut = await run(
        "sp.timeout",
        "SELECT pg_catalog.pg_sleep(5)",
        "SELECT pg_catalog.set_config('statement_timeout', '50ms', true)",
      );
      const lost = await run(
        "sp.lost",
        "SELECT pg_catalog.pg_terminate_backend(pg_catalog.pg_backend_pid())",
      );
      reasons.push(
        [timedOut, lost].map((r) =>
          r.status === "rejected"
            ? [r.reason.kind, "code" in r.reason ? r.reason.code : undefined]
            : r.status,
        ),
      );
    }
    expect(reasons[0]).toEqual([
      ["TimedOut", "57014"],
      ["ConnectionLost", undefined],
    ]);
    expect(reasons[1]).toEqual(reasons[0]);
    expect(await committed()).toEqual([]);
  });

  it("reports a connection lost while rolling a savepoint back as lost, not as the error the body caught", async () => {
    // Seed (wire-fault campaign, savepoint lane, every route): the body's domain error is
    // caught, the connection dies before `ROLLBACK TO SAVEPOINT`, and withScope used to
    // throw that caught error instead of reporting (or retrying) the lost connection.
    const domainError = new Error("undo this savepoint");
    const killOwnBackend = async (tx: Pick<ScopedTxQueryContext, "query">): Promise<void> => {
      const own = await tx.query<{ readonly pid: string }>(
        "SELECT pg_catalog.pg_backend_pid()::text AS pid",
      );
      const pid = own.rows[0]?.pid;
      await singleConn.query("SELECT pg_catalog.pg_terminate_backend($1::int)", [pid]);
      for (let i = 0; i < 500; i += 1) {
        const left = await singleConn.query<{ readonly n: string }>(
          "SELECT count(*)::text AS n FROM pg_catalog.pg_stat_activity WHERE pid = $1::int",
          [pid],
        );
        if (left.rows[0]?.n === "0") return;
        await new Promise((resolve) => setTimeout(resolve, 10));
      }
      throw new Error(`backend ${String(pid)} did not exit`);
    };
    const run = async (operation: string, maxRetries?: number) => {
      let attempts = 0;
      const result = await withScope(
        web,
        scope,
        { operation, ...(maxRetries !== undefined ? { maxRetries } : {}) },
        async (tx) => {
          attempts += 1;
          await insertBatch(tx, operation);
          await tx
            .savepoint(async () => {
              if (attempts === 1) await killOwnBackend(tx);
              throw domainError;
            })
            .catch((error: unknown) => {
              if (error !== domainError) throw error;
            });
        },
      ).catch((error: unknown) => ({ status: "threw" as const, error }));
      return { result, attempts };
    };

    const final = await run("SP-LOST-FINAL", 0);
    expect(final.result).toMatchObject({ status: "rejected", reason: { kind: "ConnectionLost" } });
    const retried = await run("SP-LOST-RETRIED");
    expect(retried.result.status).toBe("applied");
    expect(retried.attempts).toBe(2);
    expect(await committed()).toEqual(["SP-LOST-RETRIED"]);
  });

  // Seed (wire-fault campaign under full-suite load, PgBouncer -> PostgreSQL route,
  // savepoint lane, `c1 backend#42 Z(T) cut-after`): PgBouncer's 08P01 reached the client
  // but its close did not, and the savepoint's ROLLBACK TO waited behind the dead
  // connection forever. Here PostgreSQL's own 57P01 arrives and the close never does:
  // whatever the body does next, nothing may wait for an answer on that connection.
  const endOwnSession = (tx: ScopedTxQueryContext) =>
    tx.query("SELECT pg_catalog.pg_terminate_backend(pg_catalog.pg_backend_pid())");
  it.each([
    ["a statement that ended the session", (tx: ScopedTxQueryContext) => endOwnSession(tx)],
    [
      "a savepoint whose body ended the session",
      (tx: ScopedTxQueryContext) => tx.savepoint(() => endOwnSession(tx)),
    ],
    [
      "a savepoint whose body wraps that error",
      (tx: ScopedTxQueryContext) =>
        tx.savepoint(async () => {
          try {
            await endOwnSession(tx);
          } catch (error) {
            throw new Error("step failed", { cause: error });
          }
        }),
    ],
    [
      "a caller that catches that savepoint's error and continues",
      async (tx: ScopedTxQueryContext) => {
        await tx.savepoint(() => endOwnSession(tx)).catch(() => undefined);
        await tx.query("SELECT 1");
      },
    ],
    [
      "an outer savepoint whose body catches the inner one's error",
      (tx: ScopedTxQueryContext) =>
        tx.savepoint(async () => {
          await tx.savepoint(() => endOwnSession(tx)).catch(() => undefined);
        }),
    ],
  ] as const)("sends nothing more after %s", async (_, body) => {
    const target = new URL(clone.urlFor("app_web", "pgcanon_app_web"));
    const proxy = await startWireProxy({
      targetHost: target.hostname,
      targetPort: Number(target.port),
    });
    const bounded = <T>(work: Promise<T>, ms: number): Promise<T | "still waiting"> =>
      Promise.race([
        work,
        new Promise<"still waiting">((resolve) => setTimeout(() => resolve("still waiting"), ms)),
      ]);
    const run = async () => {
      const driver = createPgDriver({ connectionString: proxy.urlFor(target.toString()), max: 1 });
      try {
        return await bounded(
          withScope(driver, scope, { operation: "sp.session-ended", maxRetries: 0 }, async (tx) => {
            await insertBatch(tx, "SESSION-ENDED");
            await body(tx);
          }),
          5_000,
        );
      } finally {
        await bounded(driver.close(), 2_000);
      }
    };
    const isFatal = (m: WireMessage) =>
      m.direction === "backend" && m.type === "E" && m.detail === "57P01";
    try {
      proxy.reset();
      expect(await run()).toMatchObject({ status: "rejected", reason: { kind: "ConnectionLost" } });
      const fatal = proxy.messages().find(isFatal);
      if (fatal === undefined) throw new Error("the recorded run never saw 57P01");
      // A frame of the recorded connection that arrives after `reset()` would renumber it
      // into the next run, so let every recorded connection close first.
      for (let i = 0; i < 200 && !proxy.connections().every((c) => c.closed); i++) {
        await new Promise((resolve) => setTimeout(resolve, 10));
      }
      expect(proxy.connections().every((c) => c.closed)).toBe(true);
      // Deliver the error, then black-hole the connection so its close never arrives.
      proxy.reset([
        {
          connection: fatal.connection,
          direction: "backend",
          index: fatal.index,
          action: { kind: "stall", when: "after" },
        },
      ]);
      expect(await run()).toMatchObject({ status: "rejected", reason: { kind: "ConnectionLost" } });
      expect(proxy.firedFaults()).toHaveLength(1);
      // The stall held the connection right after PostgreSQL's 57P01, as recorded.
      const stalledOn = proxy
        .messages()
        .find(
          (m) =>
            m.connection === fatal.connection &&
            m.direction === "backend" &&
            m.index === fatal.index,
        );
      expect(stalledOn !== undefined && isFatal(stalledOn)).toBe(true);
      expect(await committed()).toEqual([]);
    } finally {
      await proxy.stop();
    }
  });

  it("rolls a savepoint back after a connection-class error that leaves the session alive", async () => {
    // 08xxx at ERROR (a bind mismatch, a remote server in postgres_fdw) is not a lost
    // session: the caller may catch it and go on.
    const result = await withScope(
      web,
      scope,
      { operation: "sp.08-error", maxRetries: 0 },
      async (tx) => {
        await tx
          .savepoint(async () => {
            await insertBatch(tx, "SP-08-UNDONE");
            await tx.query(
              "DO $$ BEGIN RAISE EXCEPTION 'remote server went away' USING ERRCODE = '08P01'; END $$",
            );
          })
          .catch(() => undefined);
        await insertBatch(tx, "SP-08-KEPT");
      },
    );
    expect(result).toMatchObject({ status: "applied" });
    expect(await committed()).toEqual(["SP-08-KEPT"]);
  });

  it("retries a transient failure raised inside a savepoint from BEGIN", async () => {
    let attempts = 0;
    const res = await withScope(web, scope, { operation: "sp.retry" }, async (tx) => {
      attempts += 1;
      await tx.savepoint(async () => {
        await insertBatch(tx, "RETRIED");
        if (attempts === 1) {
          await tx.query("DO $$ BEGIN RAISE EXCEPTION 'x' USING ERRCODE = '40001'; END $$");
        }
      });
    });
    expect(res.status).toBe("applied");
    expect(attempts).toBe(2);
    expect(await committed()).toEqual(["RETRIED"]);
  });
});
