/**
 * Core invariant: Pure, I/O-free child-set reconciliation compiler supporting
 * both the empirical PG 18.7 index-backed `three-step` strategy (DELETE missing
 * -> UPDATE matched via `unnest` -> INSERT new via `unnest`) and PG 18 scoped
 * `MERGE ... WHEN NOT MATCHED BY SOURCE ... DELETE`, bracketed by optional
 * `SET CONSTRAINTS ... DEFERRED / IMMEDIATE` for position swaps.
 */

import { buildTenantWhereForTable, encodeColValue, getTableOrThrow } from "./compile-locks.js";
import { PgCanonInvariantError } from "./errors.js";
import { assertSqlIdentifier, ParamCollector } from "./format-sql.js";
import type { AnyScope } from "./scopes.js";
import type { AnyTableDef, Graph } from "./types/graph-types.js";
import type { CompiledSqlQuery, ScopeRuntimeContext } from "./types/projection-types.js";
import type { ReconcileChildrenEffectNode } from "./types/transition-types.js";

export function compileReconcileChildren(
  graph: Graph,
  effect: ReconcileChildrenEffectNode,
  scope: AnyScope,
  runtimeCtx: ScopeRuntimeContext,
  operation: string,
  assertAllowed: (tbl: AnyTableDef) => void,
): CompiledSqlQuery[] {
  const tbl = getTableOrThrow(graph, effect.table);
  assertAllowed(tbl);

  const queries: CompiledSqlQuery[] = [];
  const deferConstraint =
    effect.deferConstraint !== undefined
      ? assertSqlIdentifier(effect.deferConstraint, "deferConstraint")
      : undefined;

  if (deferConstraint !== undefined) {
    queries.push({
      label: `${operation}.defer.${deferConstraint}`,
      sql: `SET CONSTRAINTS ${tbl.schema}.${deferConstraint} DEFERRED`,
      params: [],
      redactedParams: [],
    });
  }

  const fullParent = buildTenantWhereForTable(tbl, effect.parentKey, scope, runtimeCtx);
  const idIdent = assertSqlIdentifier(effect.idColumn, "idColumn");
  const idColDef = tbl.columns[effect.idColumn];
  if (idColDef === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_UNKNOWN_COLUMN",
      `Unknown id column "${effect.idColumn}"`,
    );
  }
  const mode = effect.mode ?? "three-step";

  if (mode === "merge") {
    const params = new ParamCollector();
    const parentConds: string[] = [];
    const parentInsertCols: string[] = [];
    const parentInsertParams: string[] = [];
    for (const [col, val] of Object.entries(fullParent)) {
      const { encoded, pgType, sensitive } = encodeColValue(tbl, col, val);
      const pSql = params.add(encoded, pgType, sensitive);
      const cIdent = assertSqlIdentifier(col, "parentCol");
      parentConds.push(`target.${cIdent} = ${pSql}`);
      parentInsertCols.push(cIdent);
      parentInsertParams.push(pSql);
    }

    const idArrayParam = params.add(
      effect.rows.map((r) => r.id),
      `${idColDef.codec.pgType}[]`,
      false,
    );
    const unnestParams = [idArrayParam];
    const incomingCols = [idIdent];
    for (const col of effect.columns) {
      const colDef = tbl.columns[col];
      if (colDef === undefined) {
        throw new PgCanonInvariantError(
          "PGCANON_UNKNOWN_COLUMN",
          `Unknown column "${tbl.name}.${col}"`,
        );
      }
      incomingCols.push(assertSqlIdentifier(col, "reconcileCol"));
      unnestParams.push(
        params.add(
          effect.rows.map((r) => encodeColValue(tbl, col, r.values[col]).encoded),
          `${colDef.codec.pgType}[]`,
          colDef.isSensitive,
        ),
      );
    }

    const updateAssign = effect.columns
      .map((c) => {
        const ci = assertSqlIdentifier(c, "col");
        return `${ci} = src.${ci}`;
      })
      .join(", ");
    const insertCols = [
      ...parentInsertCols,
      ...effect.columns.map((c) => assertSqlIdentifier(c, "col")),
    ];
    const insertVals = [
      ...parentInsertParams,
      ...effect.columns.map((c) => `src.${assertSqlIdentifier(c, "col")}`),
    ];

    queries.push({
      label: `${operation}.reconcile_merge.${tbl.name}`,
      sql: [
        `/* pgcanon:op=${operation}.reconcile_merge.${tbl.name} */`,
        `WITH incoming (${incomingCols.join(", ")}) AS (`,
        `  SELECT * FROM unnest(${unnestParams.join(", ")})`,
        ")",
        `MERGE INTO ${tbl.schema}.${tbl.name} AS target`,
        "USING incoming AS src",
        `   ON ${parentConds.join(" AND ")} AND src.${idIdent} IS NOT NULL AND target.${idIdent} = src.${idIdent}`,
        `WHEN MATCHED THEN UPDATE SET ${updateAssign}`,
        `WHEN NOT MATCHED BY TARGET THEN INSERT (${insertCols.join(", ")}) VALUES (${insertVals.join(", ")})`,
        `WHEN NOT MATCHED BY SOURCE AND ${parentConds.join(" AND ")} THEN DELETE`,
        `RETURNING merge_action(), target.${idIdent}::text AS id`,
      ].join("\n"),
      params: params.params,
      redactedParams: params.redactedParams,
    });
  } else {
    const keepIds = effect.rows.map((r) => r.id).filter((id): id is string => id !== null);

    // Step 1: DELETE removed children
    {
      const delParams = new ParamCollector();
      const conds: string[] = [];
      for (const [col, val] of Object.entries(fullParent)) {
        const { encoded, pgType, sensitive } = encodeColValue(tbl, col, val);
        conds.push(
          `${assertSqlIdentifier(col, "pCol")} = ${delParams.add(encoded, pgType, sensitive)}`,
        );
      }
      const keepParam = delParams.add(keepIds, `${idColDef.codec.pgType}[]`, false);
      conds.push(`NOT (${idIdent} = ANY(${keepParam}))`);
      queries.push({
        label: `${operation}.reconcile_3step.delete.${tbl.name}`,
        sql: [
          `/* pgcanon:op=${operation}.reconcile_3step.delete.${tbl.name} */`,
          `DELETE FROM ${tbl.schema}.${tbl.name}`,
          ` WHERE ${conds.join(" AND ")}`,
        ].join("\n"),
        params: delParams.params,
        redactedParams: delParams.redactedParams,
      });
    }

    // Step 2: UPDATE matched children via unnest
    const toUpdate = effect.rows.filter(
      (r): r is { readonly id: string; readonly values: Readonly<Record<string, unknown>> } =>
        r.id !== null,
    );
    if (toUpdate.length > 0) {
      const updParams = new ParamCollector();
      const parentConds: string[] = [];
      for (const [col, val] of Object.entries(fullParent)) {
        const { encoded, pgType, sensitive } = encodeColValue(tbl, col, val);
        parentConds.push(
          `target.${assertSqlIdentifier(col, "pCol")} = ${updParams.add(encoded, pgType, sensitive)}`,
        );
      }
      const unnestParams = [
        updParams.add(
          toUpdate.map((r) => r.id),
          `${idColDef.codec.pgType}[]`,
          false,
        ),
      ];
      const srcCols = [idIdent];
      const setParts: string[] = [];
      for (const col of effect.columns) {
        const colDef = tbl.columns[col];
        if (colDef === undefined) {
          throw new PgCanonInvariantError(
            "PGCANON_UNKNOWN_COLUMN",
            `Unknown column "${tbl.name}.${col}"`,
          );
        }
        const ci = assertSqlIdentifier(col, "updCol");
        srcCols.push(ci);
        setParts.push(`${ci} = src.${ci}`);
        unnestParams.push(
          updParams.add(
            toUpdate.map((r) => encodeColValue(tbl, col, r.values[col]).encoded),
            `${colDef.codec.pgType}[]`,
            colDef.isSensitive,
          ),
        );
      }
      queries.push({
        label: `${operation}.reconcile_3step.update.${tbl.name}`,
        sql: [
          `/* pgcanon:op=${operation}.reconcile_3step.update.${tbl.name} */`,
          `UPDATE ${tbl.schema}.${tbl.name} target`,
          `   SET ${setParts.join(", ")}`,
          `  FROM unnest(${unnestParams.join(", ")}) AS src(${srcCols.join(", ")})`,
          ` WHERE ${parentConds.join(" AND ")} AND target.${idIdent} = src.${idIdent}`,
        ].join("\n"),
        params: updParams.params,
        redactedParams: updParams.redactedParams,
      });
    }

    // Step 3: INSERT new children via unnest
    const toInsert = effect.rows.filter((r) => r.id === null);
    if (toInsert.length > 0) {
      const insParams = new ParamCollector();
      const targetCols: string[] = [];
      const selectParts: string[] = [];
      for (const [col, val] of Object.entries(fullParent)) {
        const { encoded, pgType, sensitive } = encodeColValue(tbl, col, val);
        targetCols.push(assertSqlIdentifier(col, "pCol"));
        selectParts.push(insParams.add(encoded, pgType, sensitive));
      }
      const unnestParams: string[] = [];
      const srcCols: string[] = [];
      for (const col of effect.columns) {
        const colDef = tbl.columns[col];
        if (colDef === undefined) {
          throw new PgCanonInvariantError(
            "PGCANON_UNKNOWN_COLUMN",
            `Unknown column "${tbl.name}.${col}"`,
          );
        }
        const ci = assertSqlIdentifier(col, "insCol");
        targetCols.push(ci);
        srcCols.push(ci);
        selectParts.push(`src.${ci}`);
        unnestParams.push(
          insParams.add(
            toInsert.map((r) => encodeColValue(tbl, col, r.values[col]).encoded),
            `${colDef.codec.pgType}[]`,
            colDef.isSensitive,
          ),
        );
      }
      queries.push({
        label: `${operation}.reconcile_3step.insert.${tbl.name}`,
        sql: [
          `/* pgcanon:op=${operation}.reconcile_3step.insert.${tbl.name} */`,
          `INSERT INTO ${tbl.schema}.${tbl.name} (${targetCols.join(", ")})`,
          `SELECT ${selectParts.join(", ")}`,
          `  FROM unnest(${unnestParams.join(", ")}) AS src(${srcCols.join(", ")})`,
        ].join("\n"),
        params: insParams.params,
        redactedParams: insParams.redactedParams,
      });
    }
  }

  if (deferConstraint !== undefined) {
    queries.push({
      label: `${operation}.immediate.${deferConstraint}`,
      sql: `SET CONSTRAINTS ${tbl.schema}.${deferConstraint} IMMEDIATE`,
      params: [],
      redactedParams: [],
    });
  }

  return queries;
}
