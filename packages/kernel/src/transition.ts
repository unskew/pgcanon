/**
 * Core invariant: Pure, zero-I/O constructors for all three `Transition` tiers:
 * `sqlTransition`, `lockedTransition`, and `definerTransition`. Validates
 * constraint mappings against `Graph` (including trigger-declared constraints),
 * verifies `definerTransition` functions against `Graph.spec.functions`, and
 * bans mutations on `appendOnly` tables up front.
 */

import type { OutputShapeSpec, OutputValueOf } from "./codec-shape.js";
import { createEffectBuilders, type EffectBuilders } from "./compile-write.js";
import { PgCanonInvariantError } from "./errors.js";
import { assertOperationLabel } from "./format-sql.js";
import type { Graph, ScopeKind } from "./types/graph-types.js";
import type {
  DefinerTransitionSpec,
  DerivedCanAnchorSpec,
  LockedTransitionInputSpec,
  LockedTransitionSpec,
  SqlTransitionSpec,
  Transition,
} from "./types/transition-types.js";

function collectKnownConstraints(graph: Graph): ReadonlySet<string> {
  const known = new Set<string>();
  const addForTable = (schema: string, table: string, constraint: string): void => {
    known.add(constraint);
    known.add(`${table}.${constraint}`);
    known.add(`${schema}.${table}.${constraint}`);
  };
  const addByTableName = (tableName: string, constraint: string): void => {
    const tbl = graph.tables[tableName];
    if (tbl !== undefined) {
      addForTable(tbl.schema, tbl.name, constraint);
    } else {
      known.add(constraint);
    }
  };
  for (const tbl of Object.values(graph.tables)) {
    addForTable(tbl.schema, tbl.name, `${tbl.name}_pkey`);
    for (const fk of tbl.foreignKeys) addForTable(tbl.schema, tbl.name, fk.name);
    for (const uq of tbl.uniques) addForTable(tbl.schema, tbl.name, uq.name);
    for (const chk of tbl.checks) addForTable(tbl.schema, tbl.name, chk.name);
    for (const idx of tbl.indexes) {
      if (idx.unique === true) addForTable(tbl.schema, tbl.name, idx.name);
    }
  }
  for (const tc of graph.spec.triggerConstraints) {
    addByTableName(tc.table, tc.constraint);
  }
  for (const inv of graph.spec.invariants) {
    if (inv.kind === "states") {
      addByTableName(inv.table, inv.constraintName);
    } else if (inv.kind === "counterOnAnchor") {
      addByTableName(inv.anchorTable, inv.constraintName);
    } else if (inv.kind === "setInvariant") {
      for (const c of inv.constraintNames) addByTableName(inv.table, c);
    }
  }
  return known;
}

function validateBaseTransition(
  graph: Graph,
  name: string,
  touchesTables: readonly string[],
  onConstraint: Readonly<Record<string, string>> | undefined,
  derivedCanAnchors: readonly DerivedCanAnchorSpec<unknown, string>[] | undefined,
  extraConstraints?: readonly string[],
): void {
  if (name.trim() === "") {
    throw new PgCanonInvariantError(
      "PGCANON_EMPTY_TRANSITION_NAME",
      "Transition name must be non-empty",
    );
  }
  assertOperationLabel(name);
  for (const tblName of touchesTables) {
    if (graph.tables[tblName] === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_UNKNOWN_TABLE",
        `Transition "${name}" declares unknown table "${tblName}" in touchesTables`,
      );
    }
  }
  if (onConstraint !== undefined) {
    const known = new Set(collectKnownConstraints(graph));
    for (const c of extraConstraints ?? []) known.add(c);
    for (const constraintName of Object.keys(onConstraint)) {
      if (!known.has(constraintName)) {
        throw new PgCanonInvariantError(
          "PGCANON_UNKNOWN_CONSTRAINT",
          `Transition "${name}" maps unknown constraint "${constraintName}" in onConstraint (not declared in Graph constraints, uniques, trigger raisedConstraints, or target function raisedConstraints)`,
        );
      }
    }
  }
  if (derivedCanAnchors !== undefined) {
    for (const anchor of derivedCanAnchors) {
      const inv = graph.spec.invariants.find(
        (i) => i.kind === "counterOnAnchor" && i.name === anchor.invariantName,
      );
      if (inv === undefined || inv.kind !== "counterOnAnchor") {
        throw new PgCanonInvariantError(
          "PGCANON_UNKNOWN_INVARIANT",
          `Transition "${name}" declares derivedCanAnchors entry for unknown counterOnAnchor invariant "${anchor.invariantName}"`,
        );
      }
      if (graph.tables[inv.anchorTable] === undefined) {
        throw new PgCanonInvariantError(
          "PGCANON_UNKNOWN_TABLE",
          `derivedCanAnchors invariant "${anchor.invariantName}" references unknown anchor table "${inv.anchorTable}"`,
        );
      }
    }
  }
}

export function sqlTransition<
  TInput,
  const TOutputSpec extends OutputShapeSpec,
  TGuard extends string = never,
  TConstraint extends string = never,
  const TScopes extends readonly [ScopeKind, ...ScopeKind[]] = readonly [ScopeKind, ...ScopeKind[]],
  TGraph extends Graph = Graph,
>(
  graph: TGraph,
  spec: Omit<SqlTransitionSpec<TInput, TOutputSpec, TGuard, TConstraint, TScopes, TGraph>, "tier">,
): Transition<TInput, OutputValueOf<TOutputSpec>, TGuard, TConstraint, TScopes> {
  validateBaseTransition(
    graph,
    spec.name,
    spec.touchesTables,
    spec.onConstraint,
    spec.derivedCanAnchors as readonly DerivedCanAnchorSpec<unknown, string>[] | undefined,
  );

  const fullSpec: SqlTransitionSpec<TInput, TOutputSpec, TGuard, TConstraint, TScopes, TGraph> = {
    ...spec,
    tier: "sql",
  };
  return Object.freeze({
    kind: "transition",
    tier: "sql",
    name: spec.name,
    graph,
    scopes: spec.scopes,
    ...(spec.requiredRoles !== undefined ? { requiredRoles: spec.requiredRoles } : {}),
    isolation: spec.isolation ?? "READ COMMITTED",
    touchesTables: Object.freeze([...spec.touchesTables]),
    ...(spec.inputSchema !== undefined ? { inputSchema: spec.inputSchema } : {}),
    output: spec.output,
    onConstraint: Object.freeze({ ...(spec.onConstraint ?? {}) }) as Readonly<
      Record<string, TConstraint>
    >,
    spec: fullSpec as unknown as Transition<
      TInput,
      OutputValueOf<TOutputSpec>,
      TGuard,
      TConstraint,
      TScopes
    >["spec"],
  });
}

export function lockedTransition<
  TInput,
  TState,
  const TOutputSpec extends OutputShapeSpec,
  TGuard extends string = never,
  TConstraint extends string = never,
  const TScopes extends readonly [ScopeKind, ...ScopeKind[]] = readonly [ScopeKind, ...ScopeKind[]],
  TGraph extends Graph = Graph,
>(
  graph: TGraph,
  spec: LockedTransitionInputSpec<
    TInput,
    TState,
    TOutputSpec,
    TGuard,
    TConstraint,
    TScopes,
    TGraph
  >,
): Transition<TInput, OutputValueOf<TOutputSpec>, TGuard, TConstraint, TScopes> {
  validateBaseTransition(
    graph,
    spec.name,
    spec.touchesTables,
    spec.onConstraint,
    spec.derivedCanAnchors as readonly DerivedCanAnchorSpec<unknown, string>[] | undefined,
  );

  const effectBuilders: EffectBuilders<TGraph> = createEffectBuilders(graph);
  const fullSpec: LockedTransitionSpec<
    TInput,
    TState,
    TOutputSpec,
    TGuard,
    TConstraint,
    TScopes,
    TGraph
  > = {
    ...spec,
    tier: "locked",
    decide: (args) =>
      spec.decide({
        ...args,
        effects: args.effects ?? effectBuilders,
      }),
  };
  return Object.freeze({
    kind: "transition",
    tier: "locked",
    name: spec.name,
    graph,
    scopes: spec.scopes,
    ...(spec.requiredRoles !== undefined ? { requiredRoles: spec.requiredRoles } : {}),
    isolation: spec.isolation ?? "READ COMMITTED",
    touchesTables: Object.freeze([...spec.touchesTables]),
    ...(spec.inputSchema !== undefined ? { inputSchema: spec.inputSchema } : {}),
    output: spec.output,
    onConstraint: Object.freeze({ ...(spec.onConstraint ?? {}) }) as Readonly<
      Record<string, TConstraint>
    >,
    spec: fullSpec as unknown as Transition<
      TInput,
      OutputValueOf<TOutputSpec>,
      TGuard,
      TConstraint,
      TScopes
    >["spec"],
  });
}

/**
 * Third sibling tier for zero-DML `app_web` / DB-as-backend `SECURITY DEFINER`
 * RPCs (`app.create_tenant`, `definerOnly: true` tables, retention functions).
 * Verifies the function is declared in `Graph.spec.functions` as `SECURITY DEFINER`
 * with a non-`migrator` owner and `pg_temp`-last `search_path`.
 */
export function definerTransition<
  TInput,
  const TOutputSpec extends OutputShapeSpec,
  TGuard extends string = never,
  TConstraint extends string = never,
  const TScopes extends readonly [ScopeKind, ...ScopeKind[]] = readonly [ScopeKind, ...ScopeKind[]],
>(
  graph: Graph,
  spec: Omit<DefinerTransitionSpec<TInput, TOutputSpec, TGuard, TConstraint, TScopes>, "tier">,
): Transition<TInput, OutputValueOf<TOutputSpec>, TGuard, TConstraint, TScopes> {
  const fnParts = spec.functionName.split(".");
  const schema = fnParts.length === 2 ? fnParts[0] : "app";
  const fnName = fnParts.length === 2 ? fnParts[1] : spec.functionName;
  const declared = graph.spec.functions.find(
    (f) =>
      f.schema === schema && f.name === fnName && f.argTypes.join(",") === spec.argTypes.join(","),
  );
  validateBaseTransition(
    graph,
    spec.name,
    spec.touchesTables,
    spec.onConstraint,
    spec.derivedCanAnchors as readonly DerivedCanAnchorSpec<unknown, string>[] | undefined,
    declared?.raisedConstraints,
  );
  if (declared === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_UNDECLARED_DEFINER_FN",
      `definerTransition "${spec.name}" targets undeclared function ${spec.functionName}(${spec.argTypes.join(", ")})`,
    );
  }
  if (!declared.securityDefiner) {
    throw new PgCanonInvariantError(
      "PGCANON_NOT_SECURITY_DEFINER",
      `definerTransition "${spec.name}" requires function ${spec.functionName} to be SECURITY DEFINER`,
    );
  }

  const fullSpec: DefinerTransitionSpec<TInput, TOutputSpec, TGuard, TConstraint, TScopes> = {
    ...spec,
    tier: "definer",
  };
  return Object.freeze({
    kind: "transition",
    tier: "definer",
    name: spec.name,
    graph,
    scopes: spec.scopes,
    ...(spec.requiredRoles !== undefined ? { requiredRoles: spec.requiredRoles } : {}),
    isolation: spec.isolation ?? "READ COMMITTED",
    touchesTables: Object.freeze([...spec.touchesTables]),
    ...(spec.inputSchema !== undefined ? { inputSchema: spec.inputSchema } : {}),
    output: spec.output,
    onConstraint: Object.freeze({ ...(spec.onConstraint ?? {}) }) as Readonly<
      Record<string, TConstraint>
    >,
    spec: fullSpec as unknown as Transition<
      TInput,
      OutputValueOf<TOutputSpec>,
      TGuard,
      TConstraint,
      TScopes
    >["spec"],
  });
}
