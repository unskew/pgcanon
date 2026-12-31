/**
 * Core invariant: Pure, zero-I/O two-phase composable `Graph` DSL (`defineGraph(tables)
 * .relations(...).invariants(...).policies(...)`). Fails closed on every structural
 * security invariant (missing classification, `system` with `tenant_id`, `sink` with
 * `app_web` SELECT, counter column writable by app roles, `CASCADE` into `appendOnly`,
 * `SECURITY DEFINER` missing `pg_temp`-last `search_path`).
 */

import type { PgInstant } from "@pgcanon/core";
import { codecs, PgCanonInvariantError, type PgCodec, type PgNumeric } from "@pgcanon/core";
import { assertSqlIdentifier } from "@pgcanon/core/internal";
import type {
  AnyColumnDef,
  CheckConstraintSpec,
  ColumnDef,
  ForeignKeySpec,
  FunctionSpec,
  Graph,
  GraphInvariant,
  GraphRelations,
  GraphTables,
  IndexContractSpec,
  PolicyDef,
  ReceiptStoreSpec,
  RoleName,
  RoleSpec,
  TableDef,
  TableGrantMatrix,
  TableLifecycle,
  TableScope,
  TriggerContractSpec,
  UniqueConstraintSpec,
  ViewSpec,
} from "./types/graph-types.js";
import { allowedDefinerOwners, definerSearchPathProblem } from "./verify-checks-security.js";

// ---------------------------------------------------------------------------
// Immutable Column Builders (zero Proxy, zero classes)
// ---------------------------------------------------------------------------
export interface ColumnBuilder<
  TValue,
  TNullable extends boolean = false,
  THasDefault extends boolean = false,
  TVisibleTo extends readonly string[] | undefined = undefined,
  TSensitive extends boolean = false,
> extends ColumnDef<TValue, TNullable, THasDefault, TVisibleTo, TSensitive> {
  nullable(): ColumnBuilder<TValue, true, THasDefault, TVisibleTo, TSensitive>;
  notNull(): ColumnBuilder<TValue, false, THasDefault, TVisibleTo, TSensitive>;
  default(): ColumnBuilder<TValue, TNullable, true, TVisibleTo, TSensitive>;
  generated(): ColumnBuilder<TValue, TNullable, true, TVisibleTo, TSensitive>;
  visibleTo<const TRoles extends readonly string[]>(
    roles: TRoles,
  ): ColumnBuilder<TValue, TNullable, THasDefault, TRoles, TSensitive>;
  sensitive(): ColumnBuilder<TValue, TNullable, THasDefault, TVisibleTo, true>;
}

function makeColumnBuilder<
  TValue,
  TNullable extends boolean = false,
  THasDefault extends boolean = false,
  TVisibleTo extends readonly string[] | undefined = undefined,
  TSensitive extends boolean = false,
>(
  def: ColumnDef<TValue, TNullable, THasDefault, TVisibleTo, TSensitive>,
): ColumnBuilder<TValue, TNullable, THasDefault, TVisibleTo, TSensitive> {
  return Object.freeze({
    ...def,
    nullable: () => makeColumnBuilder({ ...def, isNullable: true }),
    notNull: () => makeColumnBuilder({ ...def, isNullable: false }),
    default: () => makeColumnBuilder({ ...def, hasDefault: true }),
    generated: () => makeColumnBuilder({ ...def, hasDefault: true, isGenerated: true }),
    visibleTo: <const TRoles extends readonly string[]>(roles: TRoles) =>
      makeColumnBuilder({ ...def, allowedRoles: roles }),
    sensitive: () => makeColumnBuilder({ ...def, isSensitive: true }),
  });
}

function baseCol<TValue>(codec: PgCodec<TValue, unknown>): ColumnBuilder<TValue> {
  return makeColumnBuilder<TValue>({
    codec,
    isNullable: false,
    hasDefault: false,
    isGenerated: false,
    allowedRoles: undefined,
    isSensitive: false,
  });
}

export const col = Object.freeze({
  uuid: (): ColumnBuilder<string> => baseCol(codecs.uuid),
  text: (): ColumnBuilder<string> => baseCol(codecs.text),
  enum: <const TValues extends readonly [string, ...string[]]>(
    ...values: TValues
  ): ColumnBuilder<TValues[number]> => baseCol(codecs.textEnum(values)),
  pgEnum: <const TValues extends readonly [string, ...string[]]>(
    pgType: string,
    values: TValues,
  ): ColumnBuilder<TValues[number]> => baseCol(codecs.pgEnum(pgType, values)),
  integer: (): ColumnBuilder<number> => baseCol(codecs.integer),
  smallint: (): ColumnBuilder<number> => baseCol(codecs.smallint),
  bigint: (): ColumnBuilder<bigint> => baseCol(codecs.bigint),
  doublePrecision: (): ColumnBuilder<number> => baseCol(codecs.doublePrecision),
  boolean: (): ColumnBuilder<boolean> => baseCol(codecs.boolean),
  timestamptz: (): ColumnBuilder<PgInstant> => baseCol(codecs.timestamptz),
  date: (): ColumnBuilder<string> => baseCol(codecs.date),
  bytea: (): ColumnBuilder<string> => baseCol(codecs.bytea),
  interval: (): ColumnBuilder<string> => baseCol(codecs.interval),
  textArray: (): ColumnBuilder<readonly string[]> => baseCol(codecs.textArray),
  uuidArray: (): ColumnBuilder<readonly string[]> => baseCol(codecs.uuidArray),
  array: <TItem, TItemWire>(
    itemCodec: PgCodec<TItem, TItemWire>,
  ): ColumnBuilder<readonly TItem[]> => baseCol(codecs.array(itemCodec)),
  tstzrange: (): ColumnBuilder<string> => baseCol(codecs.tstzrange),
  numeric: (): ColumnBuilder<PgNumeric> => baseCol(codecs.numeric),
  jsonb: (): ColumnBuilder<unknown> => baseCol(codecs.jsonb),
  xid8: (): ColumnBuilder<string> => baseCol(codecs.xid8),
  tsvector: (): ColumnBuilder<string> => baseCol(codecs.tsvector),
});

// ---------------------------------------------------------------------------
// Table Definition Helper
// ---------------------------------------------------------------------------
export interface DefineTableInput<
  TColumns extends Readonly<Record<string, AnyColumnDef>>,
  TScope extends TableScope,
  TLifecycle extends TableLifecycle,
> {
  readonly schema?: string;
  readonly owner?: RoleName;
  readonly scope: TScope;
  readonly lifecycle: TLifecycle;
  readonly columns: TColumns;
  readonly primaryKey: readonly (keyof TColumns & string)[];
  readonly grants: TableGrantMatrix;
  readonly foreignKeys?: readonly ForeignKeySpec[];
  readonly uniques?: readonly UniqueConstraintSpec[];
  readonly checks?: readonly CheckConstraintSpec[];
  readonly indexes?: readonly IndexContractSpec[];
  readonly triggers?: readonly TriggerContractSpec[];
  readonly definerOnly?: boolean;
  readonly companionOf?: { readonly table: string };
}

export function defineTable<
  const TName extends string,
  const TColumns extends Readonly<Record<string, AnyColumnDef>>,
  const TScope extends TableScope,
  const TLifecycle extends TableLifecycle,
>(
  name: TName,
  input: DefineTableInput<TColumns, TScope, TLifecycle>,
): TableDef<TName, TColumns, TScope, TLifecycle> {
  return Object.freeze({
    name,
    schema: input.schema ?? "public",
    owner: input.owner ?? "migrator",
    scope: input.scope,
    lifecycle: input.lifecycle,
    columns: Object.freeze({ ...input.columns }),
    primaryKey: Object.freeze([...input.primaryKey]),
    grants: Object.freeze({ ...input.grants }),
    foreignKeys: Object.freeze([...(input.foreignKeys ?? [])]),
    uniques: Object.freeze([...(input.uniques ?? [])]),
    checks: Object.freeze([...(input.checks ?? [])]),
    indexes: Object.freeze([...(input.indexes ?? [])]),
    triggers: Object.freeze([...(input.triggers ?? [])]),
    ...(input.definerOnly !== undefined ? { definerOnly: input.definerOnly } : {}),
    ...(input.companionOf !== undefined
      ? { companionOf: Object.freeze({ ...input.companionOf }) }
      : {}),
  });
}

// ---------------------------------------------------------------------------
// Fail-Closed Graph Structural & Security Validation
// ---------------------------------------------------------------------------
function hasColumnGrant(grant: boolean | readonly string[] | undefined, column: string): boolean {
  if (grant === true) return true;
  if (Array.isArray(grant)) return grant.includes(column);
  return false;
}

export function validateGraph(graph: Graph): void {
  const tableMap = new Map(Object.values(graph.tables).map((t) => [t.name, t]));

  for (const tbl of tableMap.values()) {
    const colNames = new Set(Object.keys(tbl.columns));

    if (tbl.primaryKey.length === 0) {
      throw new PgCanonInvariantError(
        "PGCANON_GRAPH_MISSING_PK",
        `Table ${tbl.name} must declare a primaryKey`,
      );
    }
    for (const pkCol of tbl.primaryKey) {
      if (!colNames.has(pkCol)) {
        throw new PgCanonInvariantError(
          "PGCANON_GRAPH_UNKNOWN_PK_COL",
          `Table ${tbl.name} primaryKey references unknown column "${pkCol}"`,
        );
      }
    }

    for (const trigger of tbl.triggers) {
      const columns = trigger.updateOf;
      if (
        columns !== undefined &&
        (!trigger.events.includes("UPDATE") ||
          columns.length === 0 ||
          columns.some((name) => !colNames.has(name)) ||
          new Set(columns).size !== columns.length ||
          trigger.referencing !== undefined)
      ) {
        throw new PgCanonInvariantError(
          "PGCANON_GRAPH_TRIGGER_UPDATE_OF",
          `Trigger ${tbl.name}.${trigger.name} needs distinct UPDATE OF columns on an UPDATE trigger without transition tables`,
        );
      }
      if (trigger.when?.trim() === "") {
        throw new PgCanonInvariantError(
          "PGCANON_GRAPH_TRIGGER_WHEN",
          `Trigger ${tbl.name}.${trigger.name} cannot declare an empty WHEN condition`,
        );
      }
    }

    // Scope-specific structural invariants
    switch (tbl.scope.kind) {
      case "tenant": {
        const tenantKey = tbl.scope.tenantKey ?? "tenant_id";
        if (!colNames.has(tenantKey)) {
          throw new PgCanonInvariantError(
            "PGCANON_GRAPH_TENANT_KEY",
            `Tenant table ${tbl.name} must define tenant key column "${tenantKey}"`,
          );
        }
        if (tbl.primaryKey[0] !== tenantKey) {
          throw new PgCanonInvariantError(
            "PGCANON_GRAPH_TENANT_PK",
            `Tenant table ${tbl.name} primaryKey must lead with "${tenantKey}" (got [${tbl.primaryKey.join(", ")}])`,
          );
        }
        for (const uq of tbl.uniques) {
          if (uq.columns[0] !== tenantKey) {
            throw new PgCanonInvariantError(
              "PGCANON_GRAPH_TENANT_UNIQUE",
              `Unique constraint ${uq.name} on tenant table ${tbl.name} must lead with "${tenantKey}"`,
            );
          }
        }
        for (const idx of tbl.indexes) {
          if (idx.unique === true && idx.columns[0] !== tenantKey) {
            throw new PgCanonInvariantError(
              "PGCANON_GRAPH_TENANT_UNIQUE",
              `Unique index ${idx.name} on tenant table ${tbl.name} must lead with "${tenantKey}"`,
            );
          }
        }
        break;
      }
      case "system": {
        if (colNames.has("tenant_id")) {
          throw new PgCanonInvariantError(
            "PGCANON_GRAPH_SYSTEM_TENANT_ID",
            `System table ${tbl.name} must not carry a tenant_id column`,
          );
        }
        const webGrant = tbl.grants["app_web"];
        if (
          webGrant !== undefined &&
          (webGrant.select || webGrant.insert || webGrant.update || webGrant.delete)
        ) {
          throw new PgCanonInvariantError(
            "PGCANON_GRAPH_SYSTEM_WEB_GRANT",
            `System table ${tbl.name} must grant zero privileges to app_web`,
          );
        }
        break;
      }
      case "sink": {
        const webGrant = tbl.grants["app_web"];
        if (webGrant?.select || webGrant?.update || webGrant?.delete) {
          throw new PgCanonInvariantError(
            "PGCANON_GRAPH_SINK_WEB_SELECT",
            `Sink table ${tbl.name} allows INSERT only for app_web (no SELECT/UPDATE/DELETE)`,
          );
        }
        break;
      }
      case "principal":
      case "global":
      case "world":
        break;
    }

    // definerOnly tables must grant zero direct DML to app_web
    if (tbl.definerOnly === true) {
      const wg = tbl.grants["app_web"];
      if (wg !== undefined && (wg.insert || wg.update || wg.delete)) {
        throw new PgCanonInvariantError(
          "PGCANON_GRAPH_DEFINER_ONLY_DML",
          `definerOnly table ${tbl.name} must grant zero INSERT/UPDATE/DELETE to app_web`,
        );
      }
    }

    // companionOf 1:1 secret tables must match parent PK and declare a 1:1 FK to parent
    if (tbl.companionOf !== undefined) {
      const parent = tableMap.get(tbl.companionOf.table);
      if (parent === undefined) {
        throw new PgCanonInvariantError(
          "PGCANON_GRAPH_COMPANION_SHAPE",
          `Companion table ${tbl.name} references unknown parent table "${tbl.companionOf.table}"`,
        );
      }
      const hasMatchingFk = tbl.foreignKeys.some(
        (fk) =>
          fk.referencesTable === parent.name &&
          fk.columns.join(",") === tbl.primaryKey.join(",") &&
          fk.referencesColumns.join(",") === parent.primaryKey.join(","),
      );
      if (!hasMatchingFk) {
        throw new PgCanonInvariantError(
          "PGCANON_GRAPH_COMPANION_SHAPE",
          `Companion table ${tbl.name} must declare a 1:1 PK=FK referencing ${parent.name} (${parent.primaryKey.join(", ")})`,
        );
      }
    }

    // Coalescing queue invariants
    if (tbl.lifecycle.kind === "queue" && tbl.lifecycle.mode === "coalescing") {
      const revCol = tbl.lifecycle.revColumn;
      if (revCol === undefined || !colNames.has(revCol)) {
        throw new PgCanonInvariantError(
          "PGCANON_GRAPH_COALESCING_REV",
          `Coalescing queue table ${tbl.name} must declare an existing revColumn`,
        );
      }
      if (hasColumnGrant(tbl.grants["app_worker"]?.update, revCol)) {
        throw new PgCanonInvariantError(
          "PGCANON_GRAPH_COALESCING_REV_FORGERY",
          `Coalescing queue table ${tbl.name} must not grant UPDATE on revColumn "${revCol}" to app_worker`,
        );
      }
    }

    // Lifecycle-specific invariants
    if (tbl.lifecycle.kind === "appendOnly" || tbl.lifecycle.kind === "appendOnlyWithRetention") {
      for (const runtimeRole of ["app_web", "app_worker"] as const) {
        const rg = tbl.grants[runtimeRole];
        if (rg?.update || rg?.delete) {
          throw new PgCanonInvariantError(
            "PGCANON_GRAPH_APPEND_ONLY_GRANT",
            `Append-only table ${tbl.name} must not grant UPDATE or DELETE to ${runtimeRole}`,
          );
        }
      }
    }

    if (tbl.lifecycle.kind === "softArchivable" && !colNames.has(tbl.lifecycle.archivedAtColumn)) {
      throw new PgCanonInvariantError(
        "PGCANON_GRAPH_ARCHIVED_COL",
        `softArchivable table ${tbl.name} is missing column "${tbl.lifecycle.archivedAtColumn}"`,
      );
    }

    // Foreign key invariants (tenant-composite FKs + no CASCADE/SET NULL into appendOnly)
    for (const fk of tbl.foreignKeys) {
      const target = tableMap.get(fk.referencesTable);
      if (target === undefined) {
        throw new PgCanonInvariantError(
          "PGCANON_GRAPH_FK_TARGET",
          `Foreign key ${fk.name} on ${tbl.name} references undeclared table "${fk.referencesTable}"`,
        );
      }
      if (
        (tbl.scope.kind === "tenant" || tbl.scope.kind === "sink") &&
        target.scope.kind === "tenant" &&
        (target.scope.tenantKey ?? "tenant_id") === "tenant_id" &&
        fk.columns[0] !== "tenant_id"
      ) {
        throw new PgCanonInvariantError(
          "PGCANON_GRAPH_TENANT_FK",
          `Tenant FK ${fk.name} on ${tbl.name} -> ${target.name} must be composite leading with tenant_id`,
        );
      }
      if (
        (tbl.lifecycle.kind === "appendOnly" || tbl.lifecycle.kind === "appendOnlyWithRetention") &&
        (fk.onDelete === "CASCADE" || fk.onDelete === "SET NULL")
      ) {
        throw new PgCanonInvariantError(
          "PGCANON_GRAPH_APPEND_ONLY_CASCADE",
          `Append-only table ${tbl.name} FK ${fk.name} cannot use ON DELETE ${fk.onDelete}`,
        );
      }
    }
  }

  // Invariant checks: counter columns must NEVER be writable by app_web or app_worker!
  for (const inv of graph.spec.invariants) {
    if (inv.kind === "counterOnAnchor") {
      const anchor = tableMap.get(inv.anchorTable);
      if (anchor === undefined) {
        throw new PgCanonInvariantError(
          "PGCANON_GRAPH_COUNTER_ANCHOR",
          `Counter invariant ${inv.name} references unknown anchor table "${inv.anchorTable}"`,
        );
      }
      for (const appRole of ["app_web", "app_worker"] as const) {
        if (hasColumnGrant(anchor.grants[appRole]?.update, inv.counterColumn)) {
          throw new PgCanonInvariantError(
            "PGCANON_GRAPH_COUNTER_FORGERY",
            `Counter column ${inv.anchorTable}.${inv.counterColumn} must never grant UPDATE to ${appRole}`,
          );
        }
      }
    }
  }

  // SECURITY DEFINER function hygiene: trusted pg_temp-last search_path & allow-listed NOLOGIN NOBYPASSRLS owner
  const definerOwners = allowedDefinerOwners(graph);
  for (const fn of graph.spec.functions) {
    if (fn.raisedConstraints !== undefined) {
      for (const c of fn.raisedConstraints) {
        assertSqlIdentifier(c, `function ${fn.schema}.${fn.name}.raisedConstraints`);
      }
    }
    if (!fn.securityDefiner) continue;
    const spProblem = definerSearchPathProblem(`search_path=${fn.searchPath.join(", ")}`);
    if (spProblem !== null) {
      throw new PgCanonInvariantError(
        "PGCANON_GRAPH_DEFINER_SEARCH_PATH",
        `SECURITY DEFINER function ${fn.schema}.${fn.name} has an unsafe search_path (${spProblem})`,
      );
    }
    if (!definerOwners.has(fn.owner)) {
      throw new PgCanonInvariantError(
        "PGCANON_GRAPH_DEFINER_OWNER",
        `SECURITY DEFINER function ${fn.schema}.${fn.name} must be owned by an allow-listed NOLOGIN definer role, got "${fn.owner}"`,
      );
    }
  }
  // Validate optional orthogonal lockOrder DAG entries
  const seenLockOrder = new Set<string>();
  for (const tblName of graph.spec.lockOrder) {
    if (!tableMap.has(tblName) || seenLockOrder.has(tblName)) {
      throw new PgCanonInvariantError(
        "PGCANON_GRAPH_LOCK_ORDER",
        `lockOrder entry "${tblName}" is unknown or duplicated in Graph`,
      );
    }
    seenLockOrder.add(tblName);
  }
  if (graph.spec.receipts !== undefined) {
    const { table, uniqueConstraint } = graph.spec.receipts;
    if (table !== undefined && !/^[a-z_][a-z0-9_]{0,62}\.[a-z_][a-z0-9_]{0,62}$/.test(table)) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_RECEIPT_STORE",
        `Graph receipts.table must be a schema-qualified lower-case identifier, got ${JSON.stringify(table)}`,
      );
    }
    if (uniqueConstraint !== undefined && !/^[a-z_][a-z0-9_]{0,62}$/.test(uniqueConstraint)) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_RECEIPT_STORE",
        `Graph receipts.uniqueConstraint must be a lower-case identifier, got ${JSON.stringify(uniqueConstraint)}`,
      );
    }
  }
}

// ---------------------------------------------------------------------------
// Two-Phase Composable Graph Builder
// ---------------------------------------------------------------------------
export interface GraphBuilder<
  TTables extends GraphTables,
  TInvariants extends readonly GraphInvariant[] = readonly GraphInvariant[],
> extends Graph<TTables, TInvariants> {
  relations(relations: GraphRelations): GraphBuilder<TTables, TInvariants>;
  invariants<const TNext extends readonly GraphInvariant[]>(
    invariants: TNext,
  ): GraphBuilder<TTables, readonly [...TInvariants, ...TNext]>;
  policies(policies: readonly PolicyDef[]): GraphBuilder<TTables, TInvariants>;
  roles(roles: readonly RoleSpec[]): GraphBuilder<TTables, TInvariants>;
  functions(functions: readonly FunctionSpec[]): GraphBuilder<TTables, TInvariants>;
  views(views: readonly ViewSpec[]): GraphBuilder<TTables, TInvariants>;
  lockOrder(tables: readonly string[]): GraphBuilder<TTables, TInvariants>;
  receipts(spec: ReceiptStoreSpec): GraphBuilder<TTables, TInvariants>;
}

function collectTriggerConstraints(tables: GraphTables): readonly {
  readonly constraint: string;
  readonly table: string;
  readonly triggerName: string;
}[] {
  const list: {
    readonly constraint: string;
    readonly table: string;
    readonly triggerName: string;
  }[] = [];
  for (const tbl of Object.values(tables)) {
    for (const trig of tbl.triggers) {
      for (const c of trig.raisedConstraints ?? []) {
        list.push({ constraint: c, table: tbl.name, triggerName: trig.name });
      }
    }
  }
  return Object.freeze(list);
}

function makeGraphBuilder<
  TTables extends GraphTables,
  TInvariants extends readonly GraphInvariant[] = readonly GraphInvariant[],
>(state: Graph<TTables, TInvariants>): GraphBuilder<TTables, TInvariants> {
  validateGraph(state);

  return Object.freeze({
    tables: state.tables,
    spec: state.spec,
    relations: (relations: GraphRelations) =>
      makeGraphBuilder({
        ...state,
        spec: Object.freeze({
          ...state.spec,
          relations: Object.freeze({ ...state.spec.relations, ...relations }),
        }),
      }),
    invariants: <const TNext extends readonly GraphInvariant[]>(invariants: TNext) =>
      makeGraphBuilder<TTables, readonly [...TInvariants, ...TNext]>({
        ...state,
        spec: Object.freeze({
          ...state.spec,
          invariants: Object.freeze([
            ...state.spec.invariants,
            ...invariants,
          ]) as unknown as readonly [...TInvariants, ...TNext],
        }),
      }),
    policies: (policies: readonly PolicyDef[]) =>
      makeGraphBuilder({
        ...state,
        spec: Object.freeze({
          ...state.spec,
          policies: Object.freeze([...state.spec.policies, ...policies]),
        }),
      }),
    roles: (roles: readonly RoleSpec[]) =>
      makeGraphBuilder({
        ...state,
        spec: Object.freeze({
          ...state.spec,
          roles: Object.freeze([...state.spec.roles, ...roles]),
        }),
      }),
    functions: (functions: readonly FunctionSpec[]) =>
      makeGraphBuilder({
        ...state,
        spec: Object.freeze({
          ...state.spec,
          functions: Object.freeze([...state.spec.functions, ...functions]),
        }),
      }),
    views: (views: readonly ViewSpec[]) =>
      makeGraphBuilder({
        ...state,
        spec: Object.freeze({
          ...state.spec,
          views: Object.freeze([...state.spec.views, ...views]),
        }),
      }),
    lockOrder: (tables: readonly string[]) =>
      makeGraphBuilder({
        ...state,
        spec: Object.freeze({
          ...state.spec,
          lockOrder: Object.freeze([...tables]),
        }),
      }),
    receipts: (receipts: ReceiptStoreSpec) =>
      makeGraphBuilder({
        ...state,
        spec: Object.freeze({
          ...state.spec,
          receipts: Object.freeze({ ...receipts }),
        }),
      }),
  });
}

export function defineGraph<const TTables extends GraphTables>(
  tables: TTables,
): GraphBuilder<TTables, readonly []> {
  const frozenTables = Object.freeze({ ...tables }) as TTables;
  return makeGraphBuilder<TTables, readonly []>({
    tables: frozenTables,
    spec: Object.freeze({
      relations: Object.freeze({}),
      invariants: Object.freeze([]) as readonly [],
      policies: Object.freeze([]),
      roles: Object.freeze([]),
      functions: Object.freeze([]),
      views: Object.freeze([]),
      lockOrder: Object.freeze([]),
      triggerConstraints: collectTriggerConstraints(frozenTables),
    }),
  });
}
