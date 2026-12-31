/**
 * Deterministic schedules shared by the raw oracle and kernel W1–W6 tests.
 * Every paused operation is released and settled even if its peer exits early.
 */
import type { PgDriver } from "@pgcanon/kernel";
import {
  inspectActiveLocks,
  waitUntilBlockedBy,
  withTwoConnections,
} from "@pgcanon/kernel/testing";
import { expect } from "vitest";
import type { LedgerLegInput, OracleHookContext } from "../src/port.js";
import type { TestDbContext } from "./helpers.js";

type Hook = (ctx: OracleHookContext) => Promise<void>;
type Participant<T> = (hook: Hook) => Promise<T>;

function startParticipant<T>(run: Participant<T>, hold: boolean) {
  const reached = Promise.withResolvers<number>();
  const release = Promise.withResolvers<void>();
  const task = run(async (context) => {
    reached.resolve(await context.getBackendPid());
    if (hold) await release.promise;
  });
  const pid = async (): Promise<number> => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      return await Promise.race([
        reached.promise,
        task.then(() => {
          throw new Error("Transaction settled before its synchronization hook");
        }),
        new Promise<never>((_, reject) => {
          timer = setTimeout(
            () => reject(new Error("Transaction did not reach its synchronization hook")),
            5_000,
          );
        }),
      ]);
    } finally {
      clearTimeout(timer);
    }
  };
  return { task, pid, release: release.resolve };
}

export async function runBlockedPair<A, B>(
  observer: PgDriver,
  first: Participant<A>,
  second: Participant<B>,
): Promise<[A, B]> {
  const holder = startParticipant(first, true);
  let waiter: ReturnType<typeof startParticipant<B>> | undefined;
  try {
    const expectedBlockerPid = await holder.pid();
    waiter = startParticipant(second, false);
    await waitUntilBlockedBy({
      observer,
      blockedPid: await waiter.pid(),
      expectedBlockerPid,
      racingPromise: waiter.task,
    });
    holder.release();
    return await Promise.all([holder.task, waiter.task]);
  } finally {
    holder.release();
    await Promise.allSettled([holder.task, waiter?.task]);
  }
}

interface LedgerPost {
  readonly scope: { readonly kind: "tenant"; readonly tenantId: string; readonly userId: string };
  readonly description: string;
  readonly legs: readonly LedgerLegInput[];
}

/** Distinguish FOR SHARE from relation-only locks, one-row locks, and FOR KEY SHARE. */
export async function assertLedgerShareLocks(
  db: TestDbContext,
  tenantId: string,
  userId: string,
  cashId: string,
  revId: string,
  post: (input: LedgerPost, afterAnchorLock: Hook) => Promise<{ readonly status: string }>,
): Promise<void> {
  const scope = { kind: "tenant", tenantId, userId } as const;
  const legs = [
    { accountId: cashId, amountMinor: 100n, currency: "USD" },
    { accountId: revId, amountMinor: -100n, currency: "USD" },
  ];
  const select =
    "SELECT id FROM public.ledger_accounts WHERE tenant_id = $1::uuid AND id = $2::uuid";
  const probe = `${select} FOR NO KEY UPDATE`;
  const archive = `UPDATE public.ledger_accounts SET archived_at = pg_catalog.now()
    WHERE tenant_id = $1::uuid AND id = $2::uuid RETURNING id`;
  const accounts = [cashId, revId];
  const begin = "BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE";
  await withTwoConnections(db.migrator, async ({ c1, c2, pid1, pid2, track }) => {
    // Negative control. With only KEY SHARE on these rows both probes must succeed immediately.
    await c1.query(begin);
    await c2.query(begin);
    for (const account of accounts) {
      const params = [tenantId, account];
      expect((await c1.query(`${select} FOR KEY SHARE`, params)).rows).toHaveLength(1);
      expect((await c2.query(`${probe} NOWAIT`, params)).rows).toHaveLength(1);
    }
    await c2.query("ROLLBACK");
    await c1.query("ROLLBACK");

    const first = startParticipant(
      (hook) => post({ scope, description: "Concurrent A", legs }, hook),
      true,
    );
    let second: ReturnType<typeof startParticipant<{ readonly status: string }>> | undefined;
    const pending: Promise<unknown>[] = [];
    try {
      const readerA = await first.pid();
      // A MultiXact can report either member first. Prove A alone blocks each row.
      for (const account of accounts) {
        await expect(c1.query(`${probe} NOWAIT`, [tenantId, account])).rejects.toMatchObject({
          code: "55P03",
        });
      }
      second = startParticipant(
        (hook) =>
          post(
            {
              scope,
              description: "Concurrent B reversed",
              legs: [...legs]
                .reverse()
                .map((leg) => ({ ...leg, amountMinor: leg.amountMinor * 2n })),
            },
            hook,
          ),
        true,
      );
      const readerB = await second.pid();
      const readers = [readerA, readerB];
      const locks = await inspectActiveLocks(db.admin, readers);
      const granted = locks.filter(
        (row) => row.relation === "ledger_accounts" && row.mode === "RowShareLock" && row.granted,
      );
      expect(new Set(granted.map((row) => row.pid))).toEqual(new Set(readers));
      expect(readerA).not.toBe(readerB);

      await c1.query(begin);
      await c2.query(begin);
      const cash = track(c1.query(archive, [tenantId, cashId]));
      pending.push(cash);
      const revenue = track(c2.query(archive, [tenantId, revId]));
      pending.push(revenue);
      const assertBlocked = async (expectedBlockerPid: number | readonly number[]) => {
        await waitUntilBlockedBy({
          observer: db.admin,
          blockedPid: pid1,
          expectedBlockerPid,
          racingPromise: cash,
        });
        await waitUntilBlockedBy({
          observer: db.admin,
          blockedPid: pid2,
          expectedBlockerPid,
          racingPromise: revenue,
        });
      };
      await assertBlocked(readers);
      first.release();
      expect((await first.task).status).toBe("applied");
      await assertBlocked(readerB);
      second.release();
      expect((await second.task).status).toBe("applied");
      expect((await cash).rows).toHaveLength(1);
      expect((await revenue).rows).toHaveLength(1);
    } finally {
      first.release();
      second?.release();
      await Promise.allSettled([first.task, second?.task, ...pending]);
      await Promise.all([c1.query("ROLLBACK"), c2.query("ROLLBACK")]);
    }
  });
}
