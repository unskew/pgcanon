/**
 * Core invariant: while a `withScope` callback is running, no second transaction
 * opens by accident, and no query lands inside a savepoint it does not belong to.
 * `AsyncLocalStorage` is used only to DETECT nesting: it never supplies an ambient
 * connection, driver, or scope (those are always passed explicitly).
 */

import { AsyncLocalStorage } from "node:async_hooks";
import { PgCanonInvariantError } from "@pgcanon/core";

interface CallbackFrame {
  readonly operation: string;
  /** True only while the callback runs, so detached work that outlives it is not blocked. */
  active: boolean;
}

interface SavepointFrame {
  readonly name: string;
}

interface CallbackContext {
  readonly frame: CallbackFrame;
  readonly savepoint: SavepointFrame | undefined;
  readonly parent: CallbackContext | undefined;
}

const callbackContext = new AsyncLocalStorage<CallbackContext>();

/**
 * Fails closed when called from inside a running `withScope` callback. A second
 * transaction there commits on its own even if the outer one rolls back, blocks on
 * rows the outer one holds, and deadlocks the pool when no spare connection is left.
 */
export function assertNoEnclosingScope(
  label: string,
  independentTransaction: boolean | undefined,
  useTxInstead: string,
): void {
  if (independentTransaction === true) return;
  for (let ctx = callbackContext.getStore(); ctx !== undefined; ctx = ctx.parent) {
    if (!ctx.frame.active) continue;
    throw new PgCanonInvariantError(
      "PGCANON_NESTED_TRANSACTION",
      `${label} was called inside the withScope("${ctx.frame.operation}") callback; it would open a second transaction that commits even if "${ctx.frame.operation}" rolls back`,
      {
        remediation: `${useTxInstead} If this work must commit on its own, pass independentTransaction: true (it needs a spare pool connection and must not touch rows the outer transaction has locked).`,
      },
    );
  }
}

export interface TxNesting {
  /** Runs the `withScope` callback with nested-transaction detection enabled. */
  runBody<T>(body: () => Promise<T>): Promise<T>;
  /** Rejects a query issued from outside the innermost open `tx.savepoint(...)`. */
  assertQueryInOpenSavepoint(): void;
  /** Runs `body` between `SAVEPOINT` and `RELEASE`, rolling back to the savepoint on error. */
  savepoint<T>(
    execute: (sql: string) => Promise<unknown>,
    onRollbackFailed: (bodyError: unknown, rollbackError: unknown) => void,
    sessionEnded: (error: unknown) => boolean,
    body: () => Promise<T>,
  ): Promise<T>;
}

export function createTxNesting(operation: string): TxNesting {
  const frame: CallbackFrame = { operation, active: false };
  const openSavepoints: SavepointFrame[] = [];
  let savepointCount = 0;

  const callerSavepoint = (): SavepointFrame | undefined => {
    for (let ctx = callbackContext.getStore(); ctx !== undefined; ctx = ctx.parent) {
      if (ctx.frame === frame) return ctx.savepoint;
    }
    return undefined;
  };

  const assertQueryInOpenSavepoint = (): void => {
    const innermost = openSavepoints.at(-1);
    if (innermost === undefined || innermost === callerSavepoint()) return;
    throw new PgCanonInvariantError(
      "PGCANON_CONCURRENT_SAVEPOINT",
      `Operation "${operation}" used tx outside an open tx.savepoint(...) before it finished; that work would be undone if the savepoint rolled back`,
      {
        remediation:
          "Await each tx.savepoint(...) before using tx again; do not run it in Promise.all with other work on the same tx.",
      },
    );
  };

  return {
    async runBody<T>(body: () => Promise<T>): Promise<T> {
      frame.active = true;
      try {
        return await callbackContext.run(
          { frame, savepoint: undefined, parent: callbackContext.getStore() },
          body,
        );
      } finally {
        frame.active = false;
      }
    },

    assertQueryInOpenSavepoint,

    async savepoint<T>(
      execute: (sql: string) => Promise<unknown>,
      onRollbackFailed: (bodyError: unknown, rollbackError: unknown) => void,
      sessionEnded: (error: unknown) => boolean,
      body: () => Promise<T>,
    ): Promise<T> {
      assertQueryInOpenSavepoint();
      savepointCount += 1;
      const savepoint: SavepointFrame = { name: `pgcanon_sp_${savepointCount}` };
      const parent = callbackContext.getStore();
      openSavepoints.push(savepoint);
      try {
        return await callbackContext.run({ frame, savepoint, parent }, async () => {
          await execute(`SAVEPOINT ${savepoint.name}`);
          try {
            const value = await body();
            await execute(`RELEASE SAVEPOINT ${savepoint.name}`);
            return value;
          } catch (bodyError) {
            if (sessionEnded(bodyError)) {
              // This connection's session is gone: no rollback can succeed, and SQL queued
              // behind it waits forever if its close never arrives.
              onRollbackFailed(bodyError, bodyError);
              throw bodyError;
            }
            try {
              await execute(`ROLLBACK TO SAVEPOINT ${savepoint.name}`);
              await execute(`RELEASE SAVEPOINT ${savepoint.name}`);
            } catch (rollbackError) {
              // The savepoint's writes may still be in the transaction, so a caller that
              // catches `bodyError` must never be able to commit them.
              onRollbackFailed(bodyError, rollbackError);
            }
            throw bodyError;
          }
        });
      } finally {
        const index = openSavepoints.lastIndexOf(savepoint);
        if (index !== -1) openSavepoints.splice(index, 1);
      }
    },
  };
}
