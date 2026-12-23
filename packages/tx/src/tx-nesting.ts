/**
 * Core invariant: while a `withScope` callback is running, no second transaction opens by
 * accident, and every statement belongs to the level that sent it (the callback, or one
 * `tx.savepoint(...)`). A level's statements reach the server only while it is the innermost
 * open one, so rolling a savepoint back undoes all of its own work and nothing else, and a
 * level that has ended can send nothing more.
 * `AsyncLocalStorage` is used only to DETECT who is calling: it never supplies an ambient
 * connection, driver, or scope (those are always passed explicitly).
 */

import { AsyncLocalStorage } from "node:async_hooks";
import { PgCanonInvariantError } from "@pgcanon/core";

interface CallbackFrame {
  readonly operation: string;
  /** True only while the callback runs, so detached work that outlives it is not blocked. */
  active: boolean;
}

/** The callback itself, or one `tx.savepoint(...)` inside it. */
interface TxLevel {
  state: "open" | "released" | "undone";
  /** Statements (or pipelines) this level has started that have not been answered yet. */
  inFlight: number;
}

interface CallbackContext {
  readonly frame: CallbackFrame;
  readonly level: TxLevel;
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

/** One statement or pipeline, from the moment it is accepted until it is answered. */
export interface TxWork {
  /** Throws if the level that started this work has ended since; checked before each further statement. */
  assertLevelOpen(): void;
  end(): void;
}

export interface TxNesting {
  /** Runs the `withScope` callback with nested-transaction detection enabled. */
  runBody<T>(body: () => Promise<T>): Promise<T>;
  /** Accepts one statement or pipeline from the caller's level, or throws if that level may not send it. */
  beginWork(): TxWork;
  /** Whether a `tx.savepoint(...)` has started and not finished. */
  hasOpenSavepoint(): boolean;
  /** Runs `body` between `SAVEPOINT` and `RELEASE`, rolling back to the savepoint on error. */
  savepoint<T>(
    execute: (sql: string) => Promise<unknown>,
    onRollbackFailed: (bodyError: unknown, rollbackError: unknown) => void,
    body: () => Promise<T>,
  ): Promise<T>;
}

/** `SAVEPOINT`, `RELEASE` and `ROLLBACK TO` belong to no level. */
const SAVEPOINT_CONTROL: TxWork = { assertLevelOpen() {}, end() {} };

const SAVEPOINT_REMEDIATION =
  "Await each tx.savepoint(...), and everything started inside it, before using tx again; do not run it in Promise.all or Promise.race with other work on the same tx.";

/**
 * `onMisuse` receives every error that means the callback used `tx` wrongly and work it asked for
 * may be missing. The operation must then fail as a whole, even if the callback catches the error.
 */
export function createTxNesting(
  operation: string,
  onMisuse: (error: PgCanonInvariantError) => void,
): TxNesting {
  const frame: CallbackFrame = { operation, active: false };
  const root: TxLevel = { state: "open", inFlight: 0 };
  /** The callback, then every savepoint not yet closed on the server, outermost first. */
  const levels: TxLevel[] = [root];
  let savepointCount = 0;
  let sendingControl = false;

  const callerLevel = (): TxLevel => {
    for (let ctx = callbackContext.getStore(); ctx !== undefined; ctx = ctx.parent) {
      if (ctx.frame === frame) return ctx.level;
    }
    return root;
  };

  const refuse = (problem: string): PgCanonInvariantError =>
    new PgCanonInvariantError(
      "PGCANON_CONCURRENT_SAVEPOINT",
      `Operation "${operation}" ${problem}`,
      { remediation: SAVEPOINT_REMEDIATION },
    );

  const misuse = (problem: string): PgCanonInvariantError => {
    const error = refuse(problem);
    onMisuse(error);
    return error;
  };

  const assertMaySend = (level: TxLevel): void => {
    if (level.state === "undone") {
      // The savepoint failed as a whole and its caller has the error: nothing is left out.
      throw refuse("used tx from a tx.savepoint(...) that was already rolled back");
    }
    if (level.state === "released") {
      throw misuse("used tx from a tx.savepoint(...) body that had already returned");
    }
    if (level !== levels.at(-1)) {
      throw misuse(
        "used tx outside an open tx.savepoint(...) before it finished; that work would be undone if the savepoint rolled back",
      );
    }
  };

  return {
    async runBody<T>(body: () => Promise<T>): Promise<T> {
      frame.active = true;
      try {
        return await callbackContext.run(
          { frame, level: root, parent: callbackContext.getStore() },
          body,
        );
      } finally {
        frame.active = false;
      }
    },

    beginWork(): TxWork {
      if (sendingControl) return SAVEPOINT_CONTROL;
      const level = callerLevel();
      assertMaySend(level);
      level.inFlight += 1;
      return {
        assertLevelOpen: () => assertMaySend(level),
        end() {
          level.inFlight -= 1;
        },
      };
    },

    hasOpenSavepoint: () => levels.length > 1,

    async savepoint<T>(
      execute: (sql: string) => Promise<unknown>,
      onRollbackFailed: (bodyError: unknown, rollbackError: unknown) => void,
      body: () => Promise<T>,
    ): Promise<T> {
      const enclosing = callerLevel();
      assertMaySend(enclosing);
      if (enclosing.inFlight > 0) {
        throw misuse(
          "started a tx.savepoint(...) while other work on tx was still running; part of that work would be undone if the savepoint rolled back",
        );
      }
      const level: TxLevel = { state: "open", inFlight: 0 };
      levels.push(level);
      savepointCount += 1;
      const name = `pgcanon_sp_${savepointCount}`;
      // An enclosing savepoint that rolls back takes this one with it, on the server as well.
      const endedByEnclosing = (): boolean => !levels.includes(level);
      const control = (verb: string): Promise<unknown> => {
        sendingControl = true;
        try {
          return execute(`${verb} ${name}`);
        } finally {
          sendingControl = false;
        }
      };

      return callbackContext.run(
        { frame, level, parent: callbackContext.getStore() },
        async (): Promise<T> => {
          try {
            await control("SAVEPOINT");
            try {
              assertMaySend(level);
              const value = await body();
              if (level.state === "open" && (level.inFlight > 0 || levels.at(-1) !== level)) {
                const unawaited = new PgCanonInvariantError(
                  "PGCANON_UNAWAITED_EFFECT",
                  `A tx.savepoint(...) body in operation "${operation}" returned while work it started was still running`,
                  { remediation: SAVEPOINT_REMEDIATION },
                );
                onMisuse(unawaited);
                throw unawaited;
              }
              assertMaySend(level);
              level.state = "released";
              await control("RELEASE SAVEPOINT");
              return value;
            } catch (bodyError) {
              if (!endedByEnclosing()) {
                // Ends this level, and any it left open, before the rollback is sent, so
                // whatever they are still running cannot land after it.
                for (const abandoned of levels.slice(levels.indexOf(level))) {
                  abandoned.state = "undone";
                }
                levels.length = levels.indexOf(level) + 1;
                try {
                  await control("ROLLBACK TO SAVEPOINT");
                  if (!endedByEnclosing()) await control("RELEASE SAVEPOINT");
                } catch (rollbackError) {
                  // The savepoint's writes may still be in the transaction, so a caller that
                  // catches `bodyError` must never be able to commit them.
                  onRollbackFailed(bodyError, rollbackError);
                }
              }
              throw bodyError;
            }
          } finally {
            if (!endedByEnclosing()) levels.length = levels.indexOf(level);
          }
        },
      );
    },
  };
}
