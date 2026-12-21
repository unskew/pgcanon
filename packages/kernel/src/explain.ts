/**
 * Core invariant: First-class `explain()` diagnostic runner executing
 * `EXPLAIN (ANALYZE?, BUFFERS?, FORMAT JSON)` strictly inside the verified
 * `app_web`/`app_worker` capability envelope under `READ ONLY` rollback (system
 * scope attaches a pre-committed audit ticket, so the audit row survives the
 * diagnostic `ROLLBACK`), with
 * `plan_cache_mode` control (`force_custom_plan` | `force_generic_plan`) and
 * structured index / sequential-scan / buffer metrics.
 */

import {
  type AnyScope,
  assertValidScope,
  isConnectionLossError,
  PgCanonInvariantError,
  type PgDriver,
} from "@pgcanon/core";
import { safeReleaseConnection } from "@pgcanon/core/internal";
import {
  enterScopeOnConn,
  prepareScopedTransaction,
  securityBreachToThrow,
} from "@pgcanon/tx/internal";
import { assertOperationLabel, opComment } from "./format-sql.js";
import { validateStandardSchema } from "./standard-schema.js";
import type {
  CompiledSqlQuery,
  Projection,
  ProjectionCardinality,
  ProjectionStrategy,
} from "./types/projection-types.js";

export type PlanCacheMode = "auto" | "force_custom_plan" | "force_generic_plan";

export interface ExplainOptions {
  readonly analyze?: boolean;
  readonly buffers?: boolean;
  readonly planCacheMode?: PlanCacheMode;
  readonly strategy?: ProjectionStrategy;
}

export interface ExplainQueryReport {
  readonly label: string;
  readonly sql: string;
  readonly redactedParams: readonly unknown[];
  readonly planJson: Readonly<Record<string, unknown>>;
  readonly nodes: readonly Readonly<Record<string, unknown>>[];
  readonly totalCost: number;
  readonly executionTimeMs?: number;
  readonly sharedHitBlocks?: number;
  readonly sharedReadBlocks?: number;
  readonly seqScanTables: readonly string[];
  readonly indexScanNames: readonly string[];
  usesIndexOn(tableName: string): boolean;
  hasSeqScanOn(tableName: string): boolean;
}

function collectPlanNodes(
  node: Readonly<Record<string, unknown>>,
  out: Readonly<Record<string, unknown>>[] = [],
): readonly Readonly<Record<string, unknown>>[] {
  out.push(node);
  const children = node["Plans"];
  if (Array.isArray(children)) {
    for (const child of children) {
      if (typeof child === "object" && child !== null) {
        collectPlanNodes(child as Readonly<Record<string, unknown>>, out);
      }
    }
  }
  return out;
}

function summarizePlan(query: CompiledSqlQuery, rawJson: string): ExplainQueryReport {
  const parsed = JSON.parse(rawJson) as readonly {
    readonly Plan?: Readonly<Record<string, unknown>>;
    readonly "Execution Time"?: number;
  }[];
  const root = parsed[0];
  const plan = root?.Plan ?? {};
  const nodes = collectPlanNodes(plan);

  const seqScanTables: string[] = [];
  const indexScanNames: string[] = [];
  const indexedTables = new Set<string>();

  for (const n of nodes) {
    const nodeType = typeof n["Node Type"] === "string" ? n["Node Type"] : "";
    const relName = typeof n["Relation Name"] === "string" ? n["Relation Name"] : undefined;
    const idxName = typeof n["Index Name"] === "string" ? n["Index Name"] : undefined;
    if (nodeType === "Seq Scan" && relName !== undefined) {
      seqScanTables.push(relName);
    }
    if (nodeType.includes("Index") && idxName !== undefined) {
      indexScanNames.push(idxName);
      if (relName !== undefined) indexedTables.add(relName);
    }
  }

  const totalCost = typeof plan["Total Cost"] === "number" ? plan["Total Cost"] : 0;
  const executionTimeMs =
    typeof root?.["Execution Time"] === "number" ? root["Execution Time"] : undefined;
  const sharedHitBlocks =
    typeof plan["Shared Hit Blocks"] === "number" ? plan["Shared Hit Blocks"] : undefined;
  const sharedReadBlocks =
    typeof plan["Shared Read Blocks"] === "number" ? plan["Shared Read Blocks"] : undefined;

  return {
    label: query.label,
    sql: query.sql,
    redactedParams: query.redactedParams,
    planJson: plan,
    nodes,
    totalCost,
    ...(executionTimeMs !== undefined ? { executionTimeMs } : {}),
    ...(sharedHitBlocks !== undefined ? { sharedHitBlocks } : {}),
    ...(sharedReadBlocks !== undefined ? { sharedReadBlocks } : {}),
    seqScanTables,
    indexScanNames,
    usesIndexOn: (tableName: string) => indexedTables.has(tableName),
    hasSeqScanOn: (tableName: string) => seqScanTables.includes(tableName),
  };
}

/**
 * Runs PostgreSQL 18 `EXPLAIN` for a `Projection` inside its real capability
 * scope (`app_web` / `app_worker`) under `READ ONLY` rollback.
 */
export async function explain<TParams, TOutput, TWire, TCard extends ProjectionCardinality>(
  driver: PgDriver,
  projection: Projection<TParams, TOutput, TWire, TCard>,
  scope: AnyScope,
  params: NoInfer<TParams>,
  options?: ExplainOptions,
): Promise<ExplainQueryReport> {
  const validScope = assertValidScope(scope);
  const operation = assertOperationLabel(`${projection.name}.explain`);
  let validatedParams = params;
  if (projection.inputSchema !== undefined) {
    const check = await validateStandardSchema(projection.inputSchema, params);
    if (!check.ok) {
      throw new PgCanonInvariantError(
        "PGCANON_EXPLAIN_INVALID_PARAMS",
        `Invalid parameters passed to explain("${projection.name}")`,
      );
    }
    validatedParams = check.value;
  }

  const analyze = options?.analyze ?? true;
  const buffers = options?.buffers ?? analyze;
  const explainFlags = [
    ...(analyze ? ["ANALYZE"] : []),
    ...(buffers ? ["BUFFERS"] : []),
    "FORMAT JSON",
  ].join(", ");

  const conn = await driver.connect();
  let txOpen = false;
  let destroy = false;

  try {
    // U3: system scope issues the audit ticket pre-BEGIN (committed), then attaches it
    // inside the READ ONLY diagnostic transaction; ROLLBACK can no longer erase it.
    const plan = await prepareScopedTransaction(conn, validScope, operation, {
      readOnly: true,
      onEnvelopeQuery: () => {},
    });
    await conn.query(
      `${opComment(`explain.${projection.name}`)} BEGIN ISOLATION LEVEL READ COMMITTED ${plan.accessMode}`,
    );
    txOpen = true;

    const entry = await enterScopeOnConn(conn, validScope, operation, undefined, plan.ticket);
    if (entry === null) {
      await conn.query("ROLLBACK");
      txOpen = false;
      throw new PgCanonInvariantError(
        "PGCANON_EXPLAIN_ENTRY_FAILED",
        `Scope entry returned zero rows during explain("${projection.name}")`,
      );
    }

    if (options?.planCacheMode !== undefined) {
      await conn.query("SELECT pg_catalog.set_config('plan_cache_mode', $1::text, true)", [
        options.planCacheMode,
      ]);
    }

    const compiled = projection.compile(validScope, validatedParams, {
      ...(options?.strategy !== undefined ? { strategy: options.strategy } : {}),
      runtimeContext: entry.runtimeContext,
    });
    const rootQuery = compiled.strategy === "lateral" ? compiled.query : compiled.rootQuery;

    const res = await conn.query<{ readonly "QUERY PLAN": string }>(
      `EXPLAIN (${explainFlags}) ${rootQuery.sql}`,
      rootQuery.params,
    );
    await conn.query("ROLLBACK");
    txOpen = false;

    return summarizePlan(rootQuery, res.rows[0]?.["QUERY PLAN"] ?? "[]");
  } catch (error) {
    const breach = securityBreachToThrow(error);
    if (breach !== undefined) {
      destroy = true;
      throw breach;
    }
    if (isConnectionLossError(error)) {
      destroy = true;
    } else if (txOpen) {
      await conn.query("ROLLBACK").catch(() => {
        destroy = true;
      });
    }
    throw error;
  } finally {
    safeReleaseConnection(conn, destroy);
  }
}
