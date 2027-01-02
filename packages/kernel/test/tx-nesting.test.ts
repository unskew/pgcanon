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
  fromPgPool,
  isPgCanonInvariantError,
  nullableField,
  type PgDriver,
  type ScopedTxQueryContext,
  withScope,
} from "@pgcanon/tx";
import pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, inject, it } from "vitest";
import {
  type ClonedDatabaseHandle,
  cloneTemplateDatabase,
  startWireProxy,
  type WireMessage,
} from "../src/testing/index.js";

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

  const insertStatement = (code: string) => ({
    sql: "INSERT INTO public.export_batches (tenant_id, id, batch_code, created_by) VALUES ($1::uuid, pg_catalog.uuidv7(), $2::text, $3::uuid)",
    params: [TENANT, code, OWNER],
  });
  const insertBatch = (tx: Pick<ScopedTxQueryContext, "query">, code: string) => {
    const { sql, params } = insertStatement(code);
    return tx.query(sql, params);
  };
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

  it("fails the operation when tx is used outside a savepoint that is still open, even if caught", async () => {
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
    // The refused work is missing, so committing the rest would be a silent partial result.
    expect(code).toBe("PGCANON_CONCURRENT_SAVEPOINT");
    expect(await committed()).toEqual([]);
  });

  it("undoes a failed savepoint as a whole when its body left other branches running", async () => {
    const stragglers: string[] = [];
    const res = await withScope(web, scope, { operation: "sp.straggler" }, async (tx) => {
      await insertBatch(tx, "ORDER");
      const caught = await tx
        .savepoint(() =>
          Promise.all([
            (async () => {
              for (const code of ["STEP-1", "STEP-2", "STEP-3", "STEP-4"]) {
                await insertBatch(tx, code);
              }
            })().catch((error: unknown) => {
              stragglers.push(isPgCanonInvariantError(error) ? error.code : String(error));
            }),
            (async () => {
              throw new Error("promo rejected");
            })(),
          ]),
        )
        .catch((error: Error) => error.message);
      // Gives the chain time to try its next statements.
      await tx.query("SELECT pg_catalog.pg_sleep(0.05)");
      await insertBatch(tx, "AFTER");
      return caught;
    });
    expect(res.status === "applied" && res.value).toBe("promo rejected");
    expect(stragglers).toEqual(["PGCANON_CONCURRENT_SAVEPOINT"]);
    expect(await committed()).toEqual(["AFTER", "ORDER"]);
  });

  it("ends a child savepoint with its failed parent, and keeps the transaction usable", async () => {
    const child: string[] = [];
    const res = await withScope(web, scope, { operation: "sp.orphan" }, async (tx) => {
      await tx
        .savepoint(async () => {
          await insertBatch(tx, "PARENT");
          let childStarted!: () => void;
          const started = new Promise<void>((resolve) => {
            childStarted = resolve;
          });
          void codeOf(
            tx.savepoint(async () => {
              await insertBatch(tx, "CHILD-1");
              childStarted();
              await new Promise((resolve) => setTimeout(resolve, 20));
              await insertBatch(tx, "CHILD-2");
            }),
          ).then((code) => child.push(code));
          await started;
          throw new Error("parent failed");
        })
        .catch(() => {});
      await new Promise((resolve) => setTimeout(resolve, 40));
      await insertBatch(tx, "AFTER");
      await tx.savepoint(() => insertBatch(tx, "NEXT"));
    });
    expect(res.status).toBe("applied");
    expect(child).toEqual(["PGCANON_CONCURRENT_SAVEPOINT"]);
    expect(await committed()).toEqual(["AFTER", "NEXT"]);
  });

  it("refuses a savepoint while a pipeline is running, so the pipeline cannot be half undone", async () => {
    const code = await codeOf(
      withScope(web, scope, { operation: "sp.pipeline" }, async (tx) => {
        await Promise.all([
          tx.conn.pipeline?.(["P-1", "P-2", "P-3"].map(insertStatement)),
          tx
            .savepoint(async () => {
              await insertBatch(tx, "STEP");
              throw new Error("step failed");
            })
            .catch(() => {}),
        ]);
        await insertBatch(tx, "AFTER");
      }),
    );
    expect(code).toBe("PGCANON_CONCURRENT_SAVEPOINT");
    expect(await committed()).toEqual([]);

    // A failed savepoint cuts its own pipeline short: none of it survives.
    const res = await withScope(web, scope, { operation: "sp.own_pipeline" }, async (tx) => {
      let pipeline: Promise<string> | undefined;
      await tx
        .savepoint(async () => {
          pipeline = codeOf(
            Promise.resolve(tx.conn.pipeline?.(["Q-1", "Q-2"].map(insertStatement))),
          );
          throw new Error("step failed");
        })
        .catch(() => {});
      expect(await pipeline).toBe("PGCANON_CONCURRENT_SAVEPOINT");
      await insertBatch(tx, "KEPT");
    });
    expect(res.status).toBe("applied");
    expect(await committed()).toEqual(["KEPT"]);
  });

  it("never commits while a savepoint is open, or after its body left work behind", async () => {
    let late: Promise<unknown> | undefined;
    const raced = await codeOf(
      withScope(web, scope, { operation: "sp.race" }, async (tx) => {
        await insertBatch(tx, "ORDER");
        late = codeOf(
          tx.savepoint(async () => {
            await insertBatch(tx, "STEP-1");
            await new Promise((resolve) => setTimeout(resolve, 60));
            await insertBatch(tx, "STEP-2");
          }),
        );
        await new Promise((resolve) => setTimeout(resolve, 30));
      }),
    );
    expect(raced).toBe("PGCANON_UNAWAITED_EFFECT");
    expect(await late).toBe("PGCANON_ESCAPED_TRANSACTION");
    expect(await committed()).toEqual([]);

    const unawaited = await codeOf(
      withScope(web, scope, { operation: "sp.unawaited" }, async (tx) => {
        await tx
          .savepoint(async () => {
            void insertBatch(tx, "STEP");
          })
          .catch(() => {});
      }),
    );
    expect(unawaited).toBe("PGCANON_UNAWAITED_EFFECT");
    expect(await committed()).toEqual([]);

    // Work a finished body scheduled for later would otherwise be dropped without a trace.
    const scheduled = await codeOf(
      withScope(web, scope, { operation: "sp.scheduled" }, async (tx) => {
        await tx.savepoint(async () => {
          await insertBatch(tx, "STEP");
          setTimeout(() => void insertBatch(tx, "LATER"), 10);
        });
        await new Promise((resolve) => setTimeout(resolve, 30));
      }),
    );
    expect(scheduled).toBe("PGCANON_CONCURRENT_SAVEPOINT");
    expect(await committed()).toEqual([]);
  });

  it("raises no unhandledRejection for work it refuses and the callback awaits later", async () => {
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown): void => {
      unhandled.push(reason);
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      const code = await codeOf(
        withScope(web, scope, { operation: "sp.late_await" }, async (tx) => {
          const first = tx.savepoint(() => tx.query("SELECT pg_catalog.pg_sleep(0.02)"));
          const query = tx.query("SELECT 1");
          await first;
          await query;
        }),
      );
      expect(code).toBe("PGCANON_CONCURRENT_SAVEPOINT");
      await new Promise((resolve) => setTimeout(resolve, 10));
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }
    expect(unhandled).toEqual([]);
  });

  it("commits exactly what the callback was told, for random mixes of queries, pipelines and savepoints", async () => {
    // Every insert that resolved, inside savepoints that all resolved, is committed; nothing else
    // is. An operation that throws commits nothing. Each program is generated from the seed
    // before it runs, so a failure can be replayed.
    type Program =
      | { readonly kind: "insert"; readonly codes: readonly string[] }
      | { readonly kind: "pipeline"; readonly codes: readonly string[] }
      | { readonly kind: "wait"; readonly ms: number }
      | { readonly kind: "fail" }
      | { readonly kind: "seq" | "all"; readonly steps: readonly Program[] }
      | { readonly kind: "savepoint"; readonly body: Program };
    let state = 0x5eed;
    const pick = (n: number): number => {
      state = (Math.imul(state, 1_103_515_245) + 12_345) & 0x7fffffff;
      return Math.floor((state / 0x80000000) * n);
    };
    let nextCode = 0;
    const leaf = (): Program => {
      const roll = pick(10);
      if (roll < 6) return { kind: "insert", codes: [`c${nextCode++}`] };
      if (roll < 7) {
        return { kind: "pipeline", codes: [0, 1, 2].map(() => `c${nextCode++}`) };
      }
      return roll < 9 ? { kind: "wait", ms: pick(3) } : { kind: "fail" };
    };
    const seq = (length: number, make: () => Program): Program => ({
      kind: "seq",
      steps: Array.from({ length }, make),
    });
    const generate = (depth: number): Program => {
      if (depth >= 2) return leaf();
      const roll = pick(10);
      if (roll < 3) return leaf();
      if (roll < 4) return { kind: "all", steps: [generate(depth + 1), generate(depth + 1)] };
      // A step with concurrent branches is the shape that can leave work behind.
      const branches: Program = { kind: "all", steps: [seq(4, leaf), seq(2, leaf)] };
      return { kind: "savepoint", body: roll < 7 ? branches : seq(3, () => generate(depth + 1)) };
    };

    const outcomes = { applied: 0, threw: 0, undoneSteps: 0 };
    for (let index = 0; index < 200; index += 1) {
      const program = seq(3, () => generate(0));
      nextCode = 0;
      await migrator.query("DELETE FROM public.export_batches");
      const outcome = await withScope(
        web,
        scope,
        { operation: "sp.random", maxRetries: 0 },
        async (tx) => {
          // Resolves to the codes that must be in the database if everything around it commits.
          const run = async (step: Program): Promise<readonly string[]> => {
            switch (step.kind) {
              case "insert":
                for (const code of step.codes) await insertBatch(tx, code);
                return step.codes;
              case "pipeline":
                await tx.conn.pipeline?.(step.codes.map(insertStatement));
                return step.codes;
              case "wait":
                await new Promise((resolve) => setTimeout(resolve, step.ms));
                return [];
              case "fail":
                throw new Error("domain failure");
              case "seq": {
                const codes: string[] = [];
                for (const inner of step.steps) codes.push(...(await run(inner)));
                return codes;
              }
              case "all":
                return (await Promise.all(step.steps.map(run))).flat();
              case "savepoint":
                return tx
                  .savepoint(() => run(step.body))
                  .catch(() => {
                    outcomes.undoneSteps += 1;
                    return [];
                  });
            }
          };
          const codes = await run(program);
          // Gives anything a failed step left behind the chance to write.
          await tx.query("SELECT pg_catalog.pg_sleep(0.004)");
          return codes;
        },
      ).catch((error: unknown) => error);
      const applied =
        typeof outcome === "object" && outcome !== null && "status" in outcome
          ? (outcome as { readonly status: string; readonly value?: readonly string[] })
          : undefined;
      if (applied === undefined) outcomes.threw += 1;
      else outcomes.applied += 1;
      expect(await committed(), `program ${index}: ${JSON.stringify(program)}`).toEqual(
        [...(applied?.value ?? [])].sort(),
      );
    }
    // The generator must keep reaching both results, and undone steps in operations that go on.
    expect(outcomes.applied).toBeGreaterThan(40);
    expect(outcomes.threw).toBeGreaterThan(20);
    expect(outcomes.undoneSteps).toBeGreaterThan(40);
  }, 60_000);

  it("reserves internal savepoint names across guarded query paths, even when the trace reveals the nonce", async () => {
    const traces: string[] = [];
    const result = await withScope(
      web,
      scope,
      {
        operation: "sp.shadow",
        onTrace(event) {
          if (event.phase === "body") traces.push(event.sql);
        },
      },
      async (tx) => {
        await tx
          .savepoint(async () => {
            const name = traces[0]?.split(" ")[1];
            expect(name).toMatch(/^pgcanon_sp_[0-9a-f]{8}_1$/);
            await insertBatch(tx, "UNDONE");
            for (const sql of [
              `SAVEPOINT ${name}`,
              `RELEASE /* comment */ SAVEPOINT "${name}"`,
              "ROLLBACK TRANSACTION TO SAVEPOINT PGCANON_SP_1",
              String.raw`SAVEPOINT U&"pgcanon\005fsp_1"`,
              `RELEASE U&"pgcanonZ005fsp_1" UESCAPE 'Z'`,
              String.raw`SAVEPOINT U&"\+110000"`,
              String.raw`SET LOCAL U&"\+110000" = 1`,
              String.raw`SAVEPOINT U&"\d800"`,
              String.raw`SAVEPOINT U&"\0000"`,
            ]) {
              expect(await codeOf(tx.query(sql))).toBe("PGCANON_TX_CONTROL_FORBIDDEN");
              expect(await codeOf(tx.pgClient.query(sql))).toBe("PGCANON_TX_CONTROL_FORBIDDEN");
              expect(await codeOf(Promise.resolve(tx.conn.pipeline?.([{ sql }])))).toBe(
                "PGCANON_TX_CONTROL_FORBIDDEN",
              );
            }
            // Valid UTF-16 surrogate pairs in U&"..." remain accepted by PostgreSQL.
            const emojiRes = await tx.query<Record<string, string>>(
              String.raw`SELECT 'ok' AS U&"\d83d\de00"`,
            );
            expect(emojiRes.rows[0]?.["😀"]).toBe("ok");
            throw new Error("undo");
          })
          .catch((error: unknown) => expect(error).toMatchObject({ message: "undo" }));
        await insertBatch(tx, "KEPT");
      },
    );
    expect(result.status).toBe("applied");
    expect(result.metrics.bodyRoundTrips).toBe(6);
    expect(traces).toHaveLength(6);
    expect(await committed()).toEqual(["KEPT"]);
  });

  it.each(["body", "savepoint"])(
    "a caught client read timeout in the %s poisons the attempt before RELEASE or COMMIT",
    async (where) => {
      const driver = createPgDriver({
        connectionString: clone.urlFor("app_web", "pgcanon_app_web"),
        max: 1,
        query_timeout: 300,
      });
      const statements: string[] = [];
      try {
        const run = withScope(
          driver,
          scope,
          {
            operation: "sp.unanswered",
            maxRetries: 0,
            onTrace(event) {
              statements.push(event.sql);
            },
          },
          async (tx) => {
            await insertBatch(tx, "BEFORE");
            const timedOut = async () => {
              await insertBatch(tx, "STEP");
              await expect(tx.pgClient.query("SELECT pg_catalog.pg_sleep(0.5)")).rejects.toThrow(
                "Query read timeout",
              );
            };
            if (where === "body") await timedOut();
            else await tx.savepoint(timedOut).catch(() => {});
          },
        );
        await expect(run).rejects.toThrow("Query read timeout");
        expect(statements.some((sql) => /^(COMMIT|RELEASE)/.test(sql))).toBe(false);
        expect(await committed()).toEqual([]);
      } finally {
        await driver.close();
      }
    },
  );

  it("preserves a confirmed outcome and destroys the lease when txStatus throws during reset", async () => {
    const releases: boolean[] = [];
    const driver: PgDriver = {
      ...web,
      async connect() {
        const conn = await web.connect();
        return {
          ...conn,
          txStatus() {
            throw new Error("broken status hook");
          },
          release(destroy = false) {
            releases.push(destroy);
            conn.release(destroy);
          },
        };
      },
    };
    const result = await withScope(driver, scope, { operation: "sp.bad_status" }, (tx) =>
      insertBatch(tx, "APPLIED"),
    );
    expect(result.status).toBe("applied");
    expect(releases).toEqual([true]);
    expect(await committed()).toEqual(["APPLIED"]);
  });

  it("never commits when a savepoint could not be rolled back, even if the error is caught", async () => {
    const boom = new Error("boom");
    const outcome = await withScope(web, scope, { operation: "sp.broken" }, async (tx) => {
      await tx.query("SAVEPOINT outer_manual");
      await tx
        .savepoint(async () => {
          await insertBatch(tx, "STRANDED");
          // Releasing the enclosing manual savepoint also removes its child.
          await tx.query("RELEASE SAVEPOINT outer_manual");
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

  it("reports a transaction_timeout (25P04) as TimedOut after one attempt, inside a savepoint too", async () => {
    // The server ends the session with FATAL 25P04 while the body's statement runs; the
    // ROLLBACK TO SAVEPOINT that follows then fails as a lost connection. The operation
    // must still report the server's reason and must not re-run the body.
    const pool = new pg.Pool({
      connectionString: clone.urlFor("app_web", "pgcanon_app_web"),
      options: "-c transaction_timeout=300",
      max: 1,
    });
    pool.on("error", () => {});
    const driver = fromPgPool(pool);
    try {
      const reports: Record<string, unknown> = {};
      for (const where of ["outside", "savepoint", "savepoint-caught"] as const) {
        let attempts = 0;
        const result = await withScope(driver, scope, { operation: where }, async (tx) => {
          attempts += 1;
          await insertBatch(tx, where);
          const work = () => tx.query("SELECT pg_catalog.pg_sleep(5)");
          if (where === "outside") await work();
          else if (where === "savepoint") await tx.savepoint(work);
          else await tx.savepoint(work).catch(() => undefined);
        }).catch((error: unknown) => ({ status: "threw" as const, error }));
        reports[where] = {
          attempts,
          outcome:
            result.status === "rejected"
              ? [result.reason.kind, "code" in result.reason ? result.reason.code : undefined]
              : result.status,
        };
      }
      const timedOut = { attempts: 1, outcome: ["TimedOut", "25P04"] };
      expect(reports).toEqual({
        outside: timedOut,
        savepoint: timedOut,
        "savepoint-caught": timedOut,
      });
      expect(await committed()).toEqual([]);
    } finally {
      await pool.end();
    }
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

  // A session that ended before COMMIT was sent rolled back on the server, so the attempt
  // is retried, or reported as ConnectionLost on the last one: never commit_unknown.
  it.each<
    readonly [
      string,
      (tx: ScopedTxQueryContext, endSession: () => Promise<void>) => Promise<unknown>,
    ]
  >([
    ["the body returns after its idle session was terminated", (_, endSession) => endSession()],
    [
      "the body swallows the error of the statement that ended its session",
      async (tx) => {
        const swallowed = await tx
          .query("SELECT pg_catalog.pg_terminate_backend(pg_catalog.pg_backend_pid())")
          .then(
            () => undefined,
            (error: unknown) => error,
          );
        // The fatal error answered that statement (not a later, unsolicited message).
        expect(swallowed).toMatchObject({ code: "57P01", severity: "FATAL" });
      },
    ],
    [
      "the body swallows a lost connection on the SAVEPOINT statement",
      async (tx, endSession) => {
        await endSession();
        await tx.savepoint(async () => undefined).catch(() => undefined);
      },
    ],
  ])("never reports commit_unknown when %s", async (_, body) => {
    const pool = new pg.Pool({
      connectionString: clone.urlFor("app_web", "pgcanon_app_web"),
      max: 1,
    });
    pool.on("error", () => {});
    let raw: pg.PoolClient | undefined;
    pool.on("acquire", (client) => {
      raw = client;
    });
    const driver = fromPgPool(pool);
    /** Terminates this attempt's backend and waits until its client has seen the socket end. */
    const endSession = async (): Promise<void> => {
      const client = raw as (pg.PoolClient & { readonly processID?: number }) | undefined;
      if (client?.processID === undefined) throw new Error("no pooled client was acquired");
      const ended = new Promise((resolve) => client.once("end", resolve));
      await singleConn.query("SELECT pg_catalog.pg_terminate_backend($1::int)", [client.processID]);
      await ended;
    };
    const run = async (operation: string, maxRetries?: number) => {
      let attempts = 0;
      const result = await withScope(
        driver,
        scope,
        { operation, ...(maxRetries !== undefined ? { maxRetries } : {}) },
        async (tx) => {
          attempts += 1;
          await insertBatch(tx, operation);
          if (attempts === 1) await body(tx, endSession);
        },
      ).catch((error: unknown) => ({ status: "threw" as const, error }));
      return { result, attempts };
    };
    try {
      const final = await run("ENDED-FINAL", 0);
      expect(final.result).toMatchObject({
        status: "rejected",
        reason: { kind: "ConnectionLost" },
      });
      const retried = await run("ENDED-RETRIED");
      expect(retried.result).toMatchObject({ status: "applied" });
      expect(retried.attempts).toBe(2);
      expect(await committed()).toEqual(["ENDED-RETRIED"]);
    } finally {
      await pool.end();
    }
  });

  // Seed (wire-fault campaign under full-suite load, PgBouncer -> PostgreSQL route,
  // savepoint lane, `c1 backend#42 Z(T) cut-after`): PgBouncer's FATAL 08P01 reached the
  // client but its close did not, and the savepoint's ROLLBACK TO waited behind the dead
  // connection forever. Each case below gets an ErrorResponse that ended the session and
  // never sees the close: whatever the body does next, nothing may wait for an answer.
  const endOwnSession = (tx: ScopedTxQueryContext) =>
    tx.query("SELECT pg_catalog.pg_terminate_backend(pg_catalog.pg_backend_pid())");
  /**
   * PostgreSQL answers an unknown frontend message type with FATAL 08P01: a session-ending
   * error whose SQLSTATE says nothing about the session, as PgBouncer sends when it drops
   * a client. The garbage frame and the query leave in one write (the stream is corked
   * until every microtask has run), so the error answers the query.
   */
  const protocolViolation = (tx: ScopedTxQueryContext, raw: pg.PoolClient) => {
    const stream = (
      raw as unknown as {
        readonly connection: {
          readonly stream: { cork(): void; uncork(): void; write(b: Buffer): void };
        };
      }
    ).connection.stream;
    stream.cork();
    stream.write(Buffer.from([0x78, 0, 0, 0, 4]));
    const answered = tx.query("SELECT 1");
    setImmediate(() => stream.uncork());
    return answered;
  };
  type SessionEndingBody = (tx: ScopedTxQueryContext, raw: pg.PoolClient) => Promise<unknown>;
  it.each<readonly [string, string, SessionEndingBody]>([
    // Control: the outer error path never sent ROLLBACK after a connection loss.
    ["57P01", "a statement that ended the session", (tx) => endOwnSession(tx)],
    [
      "57P01",
      "a savepoint whose body ended the session",
      (tx) => tx.savepoint(() => endOwnSession(tx)),
    ],
    [
      "57P01",
      "a savepoint whose body wraps that error",
      (tx) =>
        tx.savepoint(async () => {
          try {
            await endOwnSession(tx);
          } catch (error) {
            throw new Error("step failed", { cause: error });
          }
        }),
    ],
    [
      "57P01",
      "a caller that catches that savepoint's error and continues",
      async (tx) => {
        await tx.savepoint(() => endOwnSession(tx)).catch(() => undefined);
        await tx.query("SELECT 1");
      },
    ],
    [
      "57P01",
      "an outer savepoint whose body catches the inner one's error",
      (tx) =>
        tx.savepoint(async () => {
          await tx.savepoint(() => endOwnSession(tx)).catch(() => undefined);
        }),
    ],
    [
      "57P01",
      "a second statement already queued behind it",
      async (tx) => {
        // Waits for both, so it ends only once node-postgres fails the queued statement.
        const [ended] = await Promise.allSettled([endOwnSession(tx), tx.query("SELECT 1")]);
        if (ended.status === "rejected") throw ended.reason;
      },
    ],
    [
      "08P01",
      "a savepoint whose body got FATAL 08P01",
      (tx, raw) => tx.savepoint(() => protocolViolation(tx, raw)),
    ],
  ])("does not wait for the close after %s: %s", async (code, _, body) => {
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
      const pool = new pg.Pool({ connectionString: proxy.urlFor(target.toString()), max: 1 });
      pool.on("error", () => {});
      let raw: pg.PoolClient | undefined;
      pool.on("acquire", (client) => {
        raw = client;
      });
      const driver = fromPgPool(pool);
      let waiter: Promise<string> | undefined;
      try {
        const result = await bounded(
          withScope(driver, scope, { operation: "sp.session-ended", maxRetries: 0 }, async (tx) => {
            await insertBatch(tx, "SESSION-ENDED");
            const client = raw;
            if (client === undefined) throw new Error("no pooled client was acquired");
            // A second caller queued on this one-connection pool must get a connection
            // once the dead one is released.
            waiter = pool.query("SELECT 1").then(
              () => "served",
              (error: unknown) => `failed: ${String(error)}`,
            );
            await body(tx, client);
          }),
          5_000,
        );
        const served = waiter === undefined ? "no waiter" : await bounded(waiter, 3_000);
        return { result, served };
      } finally {
        await bounded(pool.end(), 2_000);
      }
    };
    const isFatal = (m: WireMessage) =>
      m.direction === "backend" && m.type === "E" && m.detail === code;
    try {
      proxy.reset();
      expect(await run()).toMatchObject({
        result: { status: "rejected", reason: { kind: "ConnectionLost" } },
        served: "served",
      });
      const fatal = proxy.messages().find(isFatal);
      if (fatal === undefined) throw new Error(`the recorded run never saw ${code}`);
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
      expect(await run()).toMatchObject({
        result: { status: "rejected", reason: { kind: "ConnectionLost" } },
        served: "served",
      });
      expect(proxy.firedFaults()).toHaveLength(1);
      // The stall held the connection right after that ErrorResponse, as recorded.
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

  // These SQLSTATEs at ERROR (RAISE, a parallel worker, a foreign server, a bind mismatch)
  // end nothing: the caller may catch the savepoint's error and go on.
  it.each(["08P01", "08001", "57P01"])(
    "rolls a savepoint back after %s raised at ERROR and lets the caller go on",
    async (code) => {
      let caught: unknown;
      const result = await withScope(
        web,
        scope,
        { operation: "sp.error-level", maxRetries: 0 },
        async (tx) => {
          await tx
            .savepoint(async () => {
              await insertBatch(tx, "SP-ERROR-UNDONE");
              await tx.query(
                `DO $$ BEGIN RAISE EXCEPTION 'remote server went away' USING ERRCODE = '${code}'; END $$`,
              );
            })
            .catch((error: unknown) => {
              caught = error;
            });
          await insertBatch(tx, "SP-ERROR-KEPT");
        },
      );
      expect(caught).toMatchObject({ code, severity: "ERROR" });
      expect(result).toMatchObject({ status: "applied" });
      expect(await committed()).toEqual(["SP-ERROR-KEPT"]);
    },
  );

  it("runs the body once when a bind parameter mismatch raises 08P01 at ERROR, and keeps the connection", async () => {
    // A coding mistake, not a network failure: the session is fine, so nothing may be re-run.
    const pool = new pg.Pool({
      connectionString: clone.urlFor("app_web", "pgcanon_app_web"),
      max: 1,
    });
    pool.on("error", () => {});
    let removed = 0;
    pool.on("remove", () => {
      removed += 1;
    });
    const driver = fromPgPool(pool);
    const backendPid = async () =>
      (await pool.query<{ readonly pid: number }>("SELECT pg_catalog.pg_backend_pid() AS pid"))
        .rows[0]?.pid;
    try {
      const pidBefore = await backendPid();
      let bodyRuns = 0;
      const outcome = await withScope(driver, scope, { operation: "bind.mismatch" }, async (tx) => {
        bodyRuns += 1;
        await insertBatch(tx, "BIND-MISMATCH");
        await tx.query("SELECT $1::int + $2::int", [1]);
      }).catch((error: unknown) => error);
      expect(outcome).toMatchObject({ code: "08P01", severity: "ERROR" });
      expect([bodyRuns, removed]).toEqual([1, 0]);
      expect(await backendPid()).toBe(pidBefore);
      expect(await committed()).toEqual([]);
    } finally {
      await pool.end();
    }
  });

  it("retries an operation whose first statement met a FATAL idle_session_timeout (57P05)", async () => {
    // A pooled connection the server ended while it sat idle: like 57P01, nothing ran.
    const idleTimedOutFirst = (base: PgDriver) => {
      let connects = 0;
      const driver: PgDriver = {
        ...base,
        async connect() {
          connects += 1;
          const conn = await base.connect();
          if (connects > 1) return conn;
          return {
            async query() {
              conn.release(true);
              throw Object.assign(new Error("terminating connection due to idle-session timeout"), {
                code: "57P05",
                severity: "FATAL",
                routine: "ProcessInterrupts",
              });
            },
            release() {},
          };
        },
      };
      return { driver, connects: () => connects };
    };
    const scoped = idleTimedOutFirst(web);
    let bodyRuns = 0;
    const result = await withScope(
      scoped.driver,
      scope,
      { operation: "idle.timeout" },
      async (tx) => {
        bodyRuns += 1;
        await insertBatch(tx, "AFTER-IDLE-TIMEOUT");
      },
    );
    expect(result).toMatchObject({ status: "applied" });
    expect([bodyRuns, scoped.connects()]).toEqual([1, 2]);
    expect(await committed()).toEqual(["AFTER-IDLE-TIMEOUT"]);

    // This database has no jobs table: PostgreSQL's 42P01 shows the claim ran again.
    const queued = idleTimedOutFirst(worker);
    const claim = claimQueueBatch(queued.driver, queue, {
      scope: asWorker("idle-worker"),
      limit: 1,
      leaseSeconds: 30,
    });
    await expect(claim).rejects.toMatchObject({ code: "42P01" });
    expect(queued.connects()).toBe(2);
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
