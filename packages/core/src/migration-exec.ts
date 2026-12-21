/**
 * Internal single-pass SQL migration step executor shared by `@pgcanon/verify`
 * (ephemeral reference DBs) and `@pgcanon/pgtest` (template DB preparation).
 */

import { type PgDriver, type PgLeasedConnection, safeReleaseConnection } from "./driver.js";
import { isPgDatabaseError, PgCanonInvariantError } from "./errors.js";
import type { SqlMigrationStep } from "./shared-types.js";
import {
  containsPreparedTxControl,
  lexSqlStatementTokens,
  parseCanonicalRelationIdentity,
  planMigrationStatements,
} from "./sql-lex.js";

export type SqlMigrationExecutionStep = Pick<SqlMigrationStep, "name" | "sql" | "executionMode">;

type StatementTxBoundaryKind =
  | "begin"
  | "commit"
  | "commit_and_chain"
  | "rollback"
  | "rollback_and_chain"
  | "prepared_finish"
  | "other";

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
  if ((w0 === "COMMIT" || w0 === "ROLLBACK") && w1 === "PREPARED") {
    return "prepared_finish";
  }
  if (w0 === "COMMIT" || w0 === "END") {
    return hasAndChainSuffix(tokens) ? "commit_and_chain" : "commit";
  }
  if (w0 === "PREPARE" && w1 === "TRANSACTION") {
    return "commit";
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
 * Always verifies PostgreSQL is back in the idle (`ReadyForQuery` `'I'`) state via
 * `SAVEPOINT` -> `25P01` (`PGCANON_MIGRATION_UNCOMMITTED_TX`) and always disposes
 * the dedicated migration connection so session state never leaks back to a pool.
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

  if (containsPreparedTxControl(stepSql)) {
    throw new PgCanonInvariantError(
      "PGCANON_MIGRATION_PREPARED_TX_UNSUPPORTED",
      `Migration "${stepName}" contains two-phase transaction control (PREPARE TRANSACTION / COMMIT PREPARED / ROLLBACK PREPARED), which is unsupported in managed single-phase migrations`,
      {
        remediation:
          "Use standard single-phase SQL transactions (or implicit transaction execution) instead of two-phase prepared transactions in migration files.",
      },
    );
  }
  const plan = executionMode === "transactional" ? undefined : planMigrationStatements(stepSql);
  if (plan?.hasPreparedTxControl === true) {
    throw new PgCanonInvariantError(
      "PGCANON_MIGRATION_PREPARED_TX_UNSUPPORTED",
      `Migration "${stepName}" contains two-phase transaction control (PREPARE TRANSACTION / COMMIT PREPARED / ROLLBACK PREPARED), which is unsupported in managed single-phase migrations`,
      {
        remediation:
          "Use standard single-phase SQL transactions (or implicit transaction execution) instead of two-phase prepared transactions in migration files.",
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

    if (splitStatements && plan !== undefined) {
      const stmts = plan.statements;
      let inExplicitTx = false;
      let committedStatements = 0;
      for (let i = 0; i < stmts.length; i += 1) {
        const stmt = stmts[i];
        if (stmt === undefined) continue;
        const txKind = classifyStatementTxBoundary(stmt);
        try {
          await conn.query(stmt);
        } catch (stmtErr) {
          if (committedStatements > 0) {
            const txNote = inExplicitTx ? " (the active explicit transaction was rolled back)" : "";
            throw new PgCanonInvariantError(
              "PGCANON_MIGRATION_PARTIALLY_APPLIED",
              `Migration "${stepName}" failed on statement ${i + 1}/${stmts.length} during statement-by-statement execution after ${committedStatements} prior statement(s) already committed${txNote}: ${stmtErr instanceof Error ? stmtErr.message : String(stmtErr)}`,
              { cause: stmtErr },
            );
          }
          throw stmtErr;
        }
        const serverTxStatus = conn.txStatus?.();
        if (txKind === "prepared_finish") {
          committedStatements += 1;
        } else if (txKind === "commit_and_chain") {
          if (inExplicitTx) committedStatements += 1;
          inExplicitTx = true;
        } else if (txKind === "rollback_and_chain") {
          inExplicitTx = true;
        } else if (txKind === "commit") {
          if (inExplicitTx) committedStatements += 1;
          inExplicitTx = false;
        } else if (txKind === "rollback") {
          inExplicitTx = false;
        } else if (txKind === "begin") {
          inExplicitTx = true;
        } else if (serverTxStatus !== undefined) {
          if (serverTxStatus === "I") {
            committedStatements += 1;
          }
        } else if (!inExplicitTx) {
          committedStatements += 1;
        }
        if (serverTxStatus !== undefined) {
          inExplicitTx = serverTxStatus !== "I";
        }
      }
    } else {
      try {
        await conn.query(stepSql);
      } catch (err) {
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

    let leftInTransaction = false;
    try {
      await conn.query("SAVEPOINT _pgcanon_migration_idle_check");
      leftInTransaction = true;
    } catch (probeErr) {
      if (isPgDatabaseError(probeErr) && probeErr.code === "25P01") {
        leftInTransaction = false;
      } else if (isPgDatabaseError(probeErr) && probeErr.code === "25P02") {
        leftInTransaction = true;
      } else {
        throw probeErr;
      }
    }
    if (leftInTransaction) {
      await conn.query("ROLLBACK").catch(() => {});
      throw new PgCanonInvariantError(
        "PGCANON_MIGRATION_UNCOMMITTED_TX",
        `Migration "${stepName}" ended with an uncommitted explicit transaction (missing COMMIT); rolling back and aborting so migration effects are never silently discarded on disconnect`,
      );
    }
  } catch (err) {
    await conn.query("ROLLBACK").catch(() => {});
    throw err;
  } finally {
    safeReleaseConnection(conn, true);
  }
}
