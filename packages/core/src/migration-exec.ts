/**
 * Internal single-pass SQL migration step executor shared by `@pgcanon/verify`
 * (ephemeral reference DBs) and `@pgcanon/pgtest` (template DB preparation).
 */

import {
  lastQueryCommandTags,
  type PgDriver,
  type PgLeasedConnection,
  safeReleaseConnection,
  sessionEndedError,
} from "./driver.js";
import {
  FATAL_TIMEOUT_CODES,
  isCommitOutcomeUnknownError,
  isPgDatabaseError,
  isSessionEndedError,
  mayHaveEndedBackend,
  PgCanonCommitUnknownError,
  PgCanonInvariantError,
} from "./errors.js";
import type { SqlMigrationStep } from "./shared-types.js";
import {
  containsPreparedTxControl,
  lexSqlStatementTokens,
  parseCanonicalRelationIdentity,
  planMigrationStatements,
  splitTopLevelSqlStatements,
} from "./sql-lex.js";

export type SqlMigrationExecutionStep = Pick<SqlMigrationStep, "name" | "sql" | "executionMode">;

type StatementTxBoundaryKind =
  "begin" | "commit" | "commit_and_chain" | "rollback" | "rollback_and_chain" | "other";

function hasAndChainSuffix(
  tokens: readonly { readonly kind: string; readonly upper: string }[],
): boolean {
  for (let i = 1; i < tokens.length - 1; i += 1) {
    if (
      tokens[i]?.kind === "word" &&
      tokens[i]?.upper === "AND" &&
      tokens[i + 1]?.kind === "word" &&
      tokens[i + 1]?.upper === "CHAIN"
    ) {
      return true;
    }
  }
  return false;
}

function classifyStatementTxBoundary(stmt: string): StatementTxBoundaryKind {
  const tokens = lexSqlStatementTokens(stmt, 8);
  const t0 = tokens[0];
  const t1 = tokens[1];
  if (t0?.kind !== "word") return "other";
  const w0 = t0.upper;
  const w1 = t1?.kind === "word" ? t1.upper : undefined;

  if (w0 === "BEGIN" || (w0 === "START" && w1 === "TRANSACTION")) {
    return "begin";
  }
  if (w0 === "COMMIT" || w0 === "END") {
    return hasAndChainSuffix(tokens) ? "commit_and_chain" : "commit";
  }
  if (w0 === "ROLLBACK") {
    // `ROLLBACK [WORK|TRANSACTION] TO [SAVEPOINT] name` stays inside the active transaction.
    for (let i = 1; i < tokens.length; i += 1) {
      if (tokens[i]?.kind === "word" && tokens[i]?.upper === "TO") {
        return "other";
      }
    }
    return hasAndChainSuffix(tokens) ? "rollback_and_chain" : "rollback";
  }
  if (w0 === "ABORT") {
    return hasAndChainSuffix(tokens) ? "rollback_and_chain" : "rollback";
  }
  return "other";
}

/**
 * Whether a failed statement got no answer that settles whether it committed. It reads
 * the top-level error only, along the lines of `@pgcanon/tx`:
 * - an error that is not a server error (a lost connection, a client read timeout, a
 *   wrapper) is unknown; `25P03`/`25P04` fire before anything commits and are not;
 * - a statement other than `COMMIT` raised at an untranslated `ERROR` with a `routine`
 *   (PostgreSQL names the function that raised it) rolled back, whatever its SQLSTATE: a
 *   `RAISE` or an unreachable foreign server can raise `08xxx` that way;
 * - otherwise `08xxx`, `40003`, `57P01`-`57P03` and `57P05` are unknown, and so are the
 *   untranslated severities `FATAL` and `PANIC`;
 * - for a `COMMIT` statement, a severity other than an untranslated `ERROR` is unknown too
 *   (pg passes on only the translated text, which may hide a `FATAL`), unless its SQLSTATE
 *   is one that `COMMIT` raises only as an `ERROR`. A translated `PANIC` elsewhere, or at a
 *   `COMMIT` inside a script sent as one request, is reported as the server's error;
 * - for a `COMMIT` statement, an error on which the driver put no severity is unknown.
 */
function outcomeUnknown(error: unknown, isCommit: boolean): boolean {
  if (!isPgDatabaseError(error)) return true;
  if (FATAL_TIMEOUT_CODES.has(error.code ?? "")) return false;
  if (!isCommit && error.severity === "ERROR" && typeof error.routine === "string") return false;
  if (isCommitOutcomeUnknownError(error)) return true;
  return (
    isSessionEndedError(error) ||
    (isCommit && (error.severity === undefined || mayHaveEndedBackend(error)))
  );
}

async function probeMigrationCatalogContext(
  conn: PgLeasedConnection,
  targets: readonly string[],
): Promise<{ readonly hasPartitionedTarget: boolean; readonly currentSchema: string | null }> {
  try {
    const batch = await conn.query<{
      readonly cur_schema: string | null;
      readonly has_part: string;
    }>(
      `SELECT pg_catalog.current_schema()::text AS cur_schema,
              EXISTS (
                SELECT 1
                  FROM pg_catalog.unnest($1::text[]) AS t(target)
                  JOIN pg_catalog.pg_class c ON c.oid = pg_catalog.to_regclass(t.target)
                 WHERE c.relkind IN ('p', 'I')
              )::text AS has_part`,
      [targets],
    );
    const row = batch.rows[0];
    return {
      hasPartitionedTarget: row?.has_part === "t" || row?.has_part === "true",
      currentSchema: typeof row?.cur_schema === "string" ? row.cur_schema : null,
    };
  } catch {
    let currentSchema: string | null = null;
    try {
      const schemaRes = await conn.query<{ readonly cur_schema: string | null }>(
        "SELECT pg_catalog.current_schema()::text AS cur_schema",
      );
      const raw = schemaRes.rows[0]?.cur_schema;
      currentSchema = typeof raw === "string" ? raw : null;
    } catch {
      // Ignore probe error.
    }
    for (const target of targets) {
      try {
        const res = await conn.query<{ readonly relkind: string }>(
          "SELECT c.relkind::text AS relkind FROM pg_catalog.pg_class c WHERE c.oid = pg_catalog.to_regclass($1::text)",
          [target],
        );
        const rk = res.rows[0]?.relkind;
        if (rk === "p" || rk === "I") {
          return { hasPartitionedTarget: true, currentSchema };
        }
      } catch {
        // Ignore unparseable target identifier.
      }
    }
    return { hasPartitionedTarget: false, currentSchema };
  }
}

interface SimpleQueryCommitSummary {
  readonly committedStatements: number;
  readonly committedCommits: number;
  readonly sawSavepointRollback: boolean;
}

function trySplitStatements(sql: string): readonly string[] | undefined {
  try {
    return splitTopLevelSqlStatements(sql);
  } catch {
    return undefined;
  }
}

/**
 * Summarizes committed progress from PostgreSQL `CommandComplete` tag texts emitted
 * during a Simple Query script. Aligns each tag with `splitTopLevelSqlStatements(scriptSql)`
 * when available so:
 * - empty or stray `COMMIT` tags (`pendingInBlock === 0`) never count as committed work;
 * - full `ROLLBACK`/`ABORT` (distinct from `ROLLBACK TO SAVEPOINT`, which shares the
 *   `"ROLLBACK"` wire tag) always resets `pendingInBlock`, `sawSavepointInBlock`, and
 *   `sawSavepointRollbackInBlock` so rolled-back work never leaks into a later `COMMIT`.
 */
function summarizeSimpleQueryCommits(
  tags: readonly string[],
  scriptSql?: string,
  preSplitStatements?: readonly string[],
): SimpleQueryCommitSummary {
  const stmts =
    preSplitStatements ?? (scriptSql !== undefined ? trySplitStatements(scriptSql) : undefined);
  let pendingInBlock = 0;
  let sawSavepointInBlock = false;
  let sawSavepointRollbackInBlock = false;
  let committedStatements = 0;
  let committedCommits = 0;
  let sawSavepointRollback = false;
  for (let i = 0; i < tags.length; i += 1) {
    const raw = tags[i] ?? "";
    const upper = raw.trim().toUpperCase();
    if (upper === "" || upper === "BEGIN" || upper === "START TRANSACTION" || upper === "RELEASE") {
      continue;
    }
    if (upper === "SAVEPOINT") {
      sawSavepointInBlock = true;
      continue;
    }
    if (upper === "COMMIT") {
      if (pendingInBlock > 0) {
        committedCommits += 1;
        committedStatements += pendingInBlock;
        if (sawSavepointRollbackInBlock) {
          sawSavepointRollback = true;
        }
      }
      pendingInBlock = 0;
      sawSavepointInBlock = false;
      sawSavepointRollbackInBlock = false;
      continue;
    }
    if (upper === "ROLLBACK") {
      const stmt = stmts !== undefined && i < stmts.length ? stmts[i] : undefined;
      const isSavepointRollback =
        stmt !== undefined ? classifyStatementTxBoundary(stmt) === "other" : sawSavepointInBlock;
      if (isSavepointRollback) {
        sawSavepointRollbackInBlock = true;
      } else {
        pendingInBlock = 0;
        sawSavepointInBlock = false;
        sawSavepointRollbackInBlock = false;
      }
      continue;
    }
    if (upper === "ABORT") {
      pendingInBlock = 0;
      sawSavepointInBlock = false;
      sawSavepointRollbackInBlock = false;
      continue;
    }
    pendingInBlock += 1;
  }
  return { committedStatements, committedCommits, sawSavepointRollback };
}

function formatCommittedPrefix(summary: SimpleQueryCommitSummary): string {
  if (!summary.sawSavepointRollback && summary.committedStatements > 0) {
    return `${summary.committedStatements} prior statement(s) already committed`;
  }
  return `${summary.committedCommits} prior transaction(s) already committed`;
}

/**
 * Throws when the driver already knows the session has ended: it would refuse to send the
 * next statement, so that statement did not run and its outcome is not unknown.
 */
function assertSessionOpen(conn: PgLeasedConnection): void {
  const ended = sessionEndedError(conn);
  if (ended !== undefined) throw ended;
}

/**
 * Executes a single SQL migration script on ONE leased connection in a single
 * pass (NEVER replaying after executing any prefix, so non-transactional side
 * effects such as sequence `nextval`/identity advances or `PREPARE` can never
 * execute twice).
 *
 * Mode resolution BEFORE statement 0:
 * - `"statement-by-statement"`: executes each top-level statement in autocommit
 *   mode, throwing `PGCANON_MIGRATION_PARTIALLY_APPLIED` if a statement fails
 *   after prior statements have committed (tracking explicit `BEGIN`/`COMMIT`
 *   and `ReadyForQuery` status so rolled-back explicit blocks report 0 commits).
 * - `"transactional"`: executes the full script once verbatim via Simple Query Protocol.
 * - `"auto"` (default):
 *   1. Scripts with explicit `BEGIN`/`COMMIT` run via Simple Query Protocol as written.
 *   2. Scripts with unconditionally non-transactional DDL (`VACUUM`, `CREATE/DROP INDEX
 *      CONCURRENTLY`, `REINDEX CONCURRENTLY|SCHEMA|DATABASE|SYSTEM`, bare `CLUSTER`,
 *      `ALTER SYSTEM`, `CREATE/DROP DATABASE|TABLESPACE`, `DISCARD ALL`,
 *      `DETACH PARTITION CONCURRENTLY`) run statement-by-statement once.
 *   3. Multi-statement scripts with top-level `REINDEX TABLE|INDEX` or `CLUSTER <table>`
 *      and zero transaction-scoped/advisory-lock statements probe PostgreSQL
 *      `pg_class.relkind` via `to_regclass` BEFORE executing statement 0; if any target
 *      is already a partitioned relation (`'p'`/`'I'`), the script runs statement-by-
 *      statement once. Otherwise it runs atomically in one implicit transaction with no
 *      automatic replay.
 *
 * Always verifies PostgreSQL is back in the idle (`ReadyForQuery` `'I'`) state, from the
 * driver's last `ReadyForQuery` status when it reports one and otherwise via `SAVEPOINT` ->
 * `25P01` (`PGCANON_MIGRATION_UNCOMMITTED_TX`), and always destroys the dedicated migration
 * connection so session state never leaks back to a pool. A script, a `COMMIT`, or a
 * statement running in autocommit that gets no conclusive answer (see `outcomeUnknown`)
 * throws `PgCanonCommitUnknownError`; statements of an explicit block count as committed
 * only once its `COMMIT` succeeds (including any that a `ROLLBACK TO SAVEPOINT` undid).
 */
export async function executeSqlMigrationStep(
  driver: PgDriver,
  step: SqlMigrationExecutionStep,
): Promise<void> {
  // Snapshot caller-owned step fields synchronously before the first `await` so
  // mutating the step object mid-execution cannot alter SQL or execution mode.
  const stepName = step.name;
  const stepSql = step.sql;
  const executionMode = step.executionMode;

  // Two-phase commit is refused before connecting, so no statement the loop below
  // classifies can be PREPARE TRANSACTION or COMMIT/ROLLBACK PREPARED.
  const preparedTxUnsupported = (): PgCanonInvariantError =>
    new PgCanonInvariantError(
      "PGCANON_MIGRATION_PREPARED_TX_UNSUPPORTED",
      `Migration "${stepName}" contains two-phase transaction control (PREPARE TRANSACTION / COMMIT PREPARED / ROLLBACK PREPARED), which is unsupported in managed single-phase migrations`,
      {
        remediation:
          "Use standard single-phase SQL transactions (or implicit transaction execution) instead of two-phase prepared transactions in migration files.",
      },
    );
  if (containsPreparedTxControl(stepSql)) throw preparedTxUnsupported();
  const plan = executionMode === "transactional" ? undefined : planMigrationStatements(stepSql);
  if (plan?.hasPreparedTxControl === true) throw preparedTxUnsupported();
  if (
    (executionMode ?? "auto") === "auto" &&
    plan !== undefined &&
    !plan.hasNonTxDirective &&
    !plan.hasExplicitTxControl &&
    plan.hasUnconditionalNonTx &&
    plan.hasTransactionScopedOrAdvisorySql
  ) {
    throw new PgCanonInvariantError(
      "PGCANON_MIGRATION_CONFLICTING_TX_MODE",
      `Migration "${stepName}" combines non-transactional SQL with transaction-scoped statements or advisory locks. No statements were sent.`,
      {
        remediation:
          "Move non-transactional statements to a separate migration. If each statement may commit independently, explicitly select statement-by-statement execution.",
      },
    );
  }
  const conn = await driver.connect();
  try {
    let splitStatements = false;
    if (executionMode === "statement-by-statement") {
      splitStatements = true;
    } else if (plan !== undefined) {
      if (plan.hasNonTxDirective) {
        splitStatements = true;
      } else if (plan.hasExplicitTxControl) {
        splitStatements = false;
      } else if (plan.hasUnconditionalNonTx) {
        splitStatements = true;
      } else if (plan.statements.length > 1 && !plan.hasTransactionScopedOrAdvisorySql) {
        if (plan.hasSameScriptPartitionedUtility) {
          splitStatements = true;
        } else if (plan.catalogDependentTargets.length > 0) {
          const probeTargets = [
            ...new Set(
              plan.catalogDependentTargets
                .filter((t) => !plan.setsSearchPath || t.isQualified)
                .map((t) => t.target),
            ),
          ];
          const catalogCtx = await probeMigrationCatalogContext(conn, probeTargets);
          if (catalogCtx.hasPartitionedTarget) {
            splitStatements = true;
          } else if (
            !plan.setsSearchPath &&
            catalogCtx.currentSchema !== null &&
            plan.createdPartitionedRelations.length > 0
          ) {
            const curSchema = catalogCtx.currentSchema;
            for (const dep of plan.catalogDependentTargets) {
              const parsedDep = parseCanonicalRelationIdentity(dep.target);
              const depSchema = parsedDep.schema ?? curSchema;
              const matchesPriorCreated = plan.createdPartitionedRelations.some(
                (created) =>
                  created.statementIndex < dep.statementIndex &&
                  (created.schema ?? curSchema) === depSchema &&
                  created.name === parsedDep.name,
              );
              if (matchesPriorCreated) {
                splitStatements = true;
                break;
              }
            }
          }
        }
      }
    }

    let committedStatements = 0;
    let simpleCommitSummary: SimpleQueryCommitSummary | undefined;
    if (splitStatements && plan !== undefined) {
      const stmts = plan.statements;
      let inExplicitTx = false;
      // Statements run inside the open explicit block: committed only once its COMMIT is.
      let pendingInBlock = 0;
      for (let i = 0; i < stmts.length; i += 1) {
        const stmt = stmts[i];
        if (stmt === undefined) continue;
        const txKind = classifyStatementTxBoundary(stmt);
        let sent = false;
        try {
          assertSessionOpen(conn);
          sent = true;
          await conn.query(stmt);
        } catch (stmtErr) {
          const reason = stmtErr instanceof Error ? stmtErr.message : String(stmtErr);
          // Only a COMMIT, or a statement running in autocommit, can have committed before
          // its reply was lost; BEGIN, ROLLBACK and statements inside an open block cannot.
          const isCommit = txKind === "commit" || txKind === "commit_and_chain";
          if (
            sent &&
            (isCommit || (txKind === "other" && !inExplicitTx)) &&
            outcomeUnknown(stmtErr, isCommit)
          ) {
            const known =
              committedStatements > 0
                ? ` ${committedStatements} earlier statement(s) are known committed.`
                : "";
            throw new PgCanonCommitUnknownError(
              stepName,
              `Migration "${stepName}" got no conclusive answer to ${isCommit ? "the COMMIT at " : ""}statement ${i + 1}/${stmts.length}, so whether it committed is unknown.${known} Check the database before running it again: ${reason}`,
              { cause: stmtErr },
            );
          }
          if (committedStatements > 0) {
            const txNote = inExplicitTx ? " (the active explicit transaction was rolled back)" : "";
            throw new PgCanonInvariantError(
              "PGCANON_MIGRATION_PARTIALLY_APPLIED",
              `Migration "${stepName}" failed on statement ${i + 1}/${stmts.length} during statement-by-statement execution after ${committedStatements} prior statement(s) already committed${txNote}: ${reason}`,
              { cause: stmtErr },
            );
          }
          throw stmtErr;
        }
        const serverTxStatus = conn.txStatus?.();
        if (txKind === "commit" || txKind === "commit_and_chain") {
          committedStatements += pendingInBlock;
          pendingInBlock = 0;
          inExplicitTx = txKind === "commit_and_chain";
        } else if (txKind === "rollback" || txKind === "rollback_and_chain") {
          pendingInBlock = 0;
          inExplicitTx = txKind === "rollback_and_chain";
        } else if (txKind === "begin") {
          // A BEGIN inside an open block is only a warning (25001); the block goes on.
          if (!inExplicitTx) pendingInBlock = 0;
          inExplicitTx = true;
        } else if (serverTxStatus !== undefined ? serverTxStatus !== "I" : inExplicitTx) {
          pendingInBlock += 1;
        } else {
          committedStatements += 1;
        }
        if (serverTxStatus !== undefined) {
          inExplicitTx = serverTxStatus !== "I";
        }
      }
    } else {
      assertSessionOpen(conn);
      try {
        const res = await conn.query(stepSql);
        const wireTags = lastQueryCommandTags(conn);
        if (wireTags !== undefined) {
          simpleCommitSummary = summarizeSimpleQueryCommits(wireTags, stepSql, plan?.statements);
        } else if (res.results !== undefined) {
          simpleCommitSummary = summarizeSimpleQueryCommits(
            res.results.map((r) => r.command ?? ""),
            stepSql,
            plan?.statements,
          );
        }
      } catch (err) {
        const wireTags = lastQueryCommandTags(conn);
        const commitSummary =
          wireTags !== undefined
            ? summarizeSimpleQueryCommits(wireTags, stepSql, plan?.statements)
            : undefined;
        // The whole script is one request: with no conclusive answer it may have committed.
        if (outcomeUnknown(err, false)) {
          const known =
            commitSummary !== undefined && commitSummary.committedCommits > 0
              ? ` ${formatCommittedPrefix(commitSummary)}.`
              : "";
          throw new PgCanonCommitUnknownError(
            stepName,
            `Migration "${stepName}" got no conclusive answer to its script, so whether it committed is unknown.${known} Check the database before running it again: ${err instanceof Error ? err.message : String(err)}`,
            { cause: err },
          );
        }
        if (commitSummary !== undefined && commitSummary.committedCommits > 0) {
          const reason = err instanceof Error ? err.message : String(err);
          throw new PgCanonInvariantError(
            "PGCANON_MIGRATION_PARTIALLY_APPLIED",
            `Migration "${stepName}" failed after ${formatCommittedPrefix(commitSummary)}: ${reason}`,
            { cause: err },
          );
        }
        if (isPgDatabaseError(err) && err.code === "25001" && !err.hint) {
          try {
            Object.defineProperty(err, "hint", {
              value:
                "Split non-transactional DDL (such as partitioned REINDEX/CLUSTER or VACUUM) into its own migration file, add a `-- pgcanon: non-transactional` header comment, schema-qualify targets when setting search_path, or pass executionMode: 'statement-by-statement'.",
              configurable: true,
              enumerable: true,
            });
          } catch {
            // Non-extensible error object; rethrow unchanged.
          }
        }
        throw err;
      }
    }

    const committedPrefixLabel =
      simpleCommitSummary !== undefined && simpleCommitSummary.committedCommits > 0
        ? formatCommittedPrefix(simpleCommitSummary)
        : `${committedStatements} prior statement(s) already committed`;
    const hasCommittedWork =
      committedStatements > 0 ||
      (simpleCommitSummary !== undefined && simpleCommitSummary.committedCommits > 0);

    // The driver's last ReadyForQuery status answers without a round trip; a driver that
    // does not report it gets the SAVEPOINT probe, which only a transaction accepts.
    const lastStatus = conn.txStatus?.();
    let leftInTransaction = lastStatus === "T" || lastStatus === "E";
    if (lastStatus === undefined) {
      try {
        await conn.query("SAVEPOINT _pgcanon_migration_idle_check");
        leftInTransaction = true;
      } catch (probeErr) {
        if (isPgDatabaseError(probeErr) && probeErr.code === "25P01") {
          leftInTransaction = false;
        } else if (isPgDatabaseError(probeErr) && probeErr.code === "25P02") {
          leftInTransaction = true;
        } else if (hasCommittedWork) {
          const reason = probeErr instanceof Error ? probeErr.message : String(probeErr);
          throw new PgCanonInvariantError(
            "PGCANON_MIGRATION_PARTIALLY_APPLIED",
            `Migration "${stepName}" failed while checking transaction status after ${committedPrefixLabel}: ${reason}`,
            { cause: probeErr },
          );
        } else {
          throw probeErr;
        }
      }
    }
    if (leftInTransaction) {
      if (hasCommittedWork) {
        throw new PgCanonInvariantError(
          "PGCANON_MIGRATION_PARTIALLY_APPLIED",
          `Migration "${stepName}" ended with an uncommitted explicit transaction (missing COMMIT) after ${committedPrefixLabel}; rolling back the trailing transaction and aborting`,
        );
      }
      throw new PgCanonInvariantError(
        "PGCANON_MIGRATION_UNCOMMITTED_TX",
        `Migration "${stepName}" ended with an uncommitted explicit transaction (missing COMMIT); rolling back and aborting so migration effects are never silently discarded on disconnect`,
      );
    }
  } finally {
    // Always destroyed, never returned to a pool: closing the session rolls back any open
    // transaction, without waiting on a ROLLBACK that a stalled connection would never answer.
    safeReleaseConnection(conn, true);
  }
}
