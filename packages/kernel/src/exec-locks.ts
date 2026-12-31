/**
 * Core invariant: Pre-write counter/footprint anchor verification and canonical
 * ordered lock execution (`scopeLock`, `advisoryLock`, `lockPeers`) using zero
 * domain literals, strict `assertExactlyOne` defaults, and `pg_backend_pid()`.
 */

import type { AnyScope, PgConnection } from "@pgcanon/core";
import { PgCanonInvariantError } from "@pgcanon/core";
import {
  compileGroupedLocks,
  type HeldLock,
  planLockOrderWithIndices,
  rowLockStrength,
} from "./compile-locks.js";
import type { ForeignKeySpec, Graph } from "./types/graph-types.js";
import type { ScopeRuntimeContext } from "./types/projection-types.js";
import type {
  AnyTransition,
  LockSpec,
  SqlTraceEvent,
  TransitionIsolation,
} from "./types/transition-types.js";

const ANCHOR_PLACEHOLDER_RE = /<([a-z_]+)>/g;
const WRITE_LOCK_STRENGTHS = new Set(["FOR NO KEY UPDATE", "FOR UPDATE"]);

/** Hold one private copy through planning, acquisition, and any later atomic refresh. */
export function snapshotLocks(locks: readonly LockSpec[]): readonly LockSpec[] {
  return locks.map((request) => {
    const lock = { ...request };
    if (lock.kind === "advisoryLock") return lock;
    const selection =
      lock.selectColumns === undefined ? {} : { selectColumns: [...lock.selectColumns] };
    return lock.kind === "scopeLock"
      ? { ...lock, ...selection, where: { ...lock.where } }
      : { ...lock, ...selection, keys: lock.keys.map((key) => ({ ...key })) };
  });
}

export interface TableAnchor {
  readonly sourceTable: string;
  readonly anchorTable: string;
  readonly foreignKey?: ForeignKeySpec;
}

function tableAnchor(graph: Graph, sourceTable: string, anchorTable: string): TableAnchor {
  const candidates =
    graph.tables[sourceTable]?.foreignKeys.filter((key) => key.referencesTable === anchorTable) ??
    [];
  const foreignKey = candidates.length === 1 ? candidates[0] : undefined;
  return { sourceTable, anchorTable, ...(foreignKey === undefined ? {} : { foreignKey }) };
}

/** Resolves `<tenant_id>` / `<user_id>` / `<actor>` placeholders in a declared footprint anchor. */
export function resolveFootprintAnchorKey(
  template: string,
  runtime: ScopeRuntimeContext,
  footprintName: string,
): string {
  return template.replace(ANCHOR_PLACEHOLDER_RE, (_match, name: string) => {
    const value =
      name === "tenant_id"
        ? runtime.tenantId
        : name === "user_id"
          ? runtime.userId
          : name === "actor"
            ? runtime.actor
            : undefined;
    if (value === undefined || value === "") {
      throw new PgCanonInvariantError(
        "PGCANON_FOOTPRINT_ANCHOR_TEMPLATE",
        `Footprint "${footprintName}" anchor placeholder <${name}> cannot be resolved in this scope`,
      );
    }
    return value;
  });
}

/**
 * Verifies declared anchors BEFORE any lock is taken (zero domain literals):
 * - `counterOnAnchor`: touching `sourceTable` requires a row lock on `anchorTable`
 *   with write strength (`FOR NO KEY UPDATE` / `FOR UPDATE`, never `FOR SHARE`).
 * - `footprint` (under `READ COMMITTED`): touching any covered table requires the
 *   declared anchor. Advisory anchors (`advisory:<key template>`) must match the
 *   resolved key exactly; writers of the aggregate root (`covers[0]`) must hold it
 *   exclusively, writers of other covered tables may hold it `shared`. Table anchors
 *   (`table:<name>` or `<name>`) require a row lock on that table (write strength
 *   for aggregate-root writers).
 */
export function assertCounterAnchorsLocked(
  transition: AnyTransition,
  locks: readonly LockSpec[],
  scopeKind: AnyScope["kind"],
  runtime: ScopeRuntimeContext,
  effectiveIsolation: TransitionIsolation = transition.isolation,
): readonly TableAnchor[] {
  if (transition.tier === "definer") return [];
  const anchors: TableAnchor[] = [];
  const rowLocks = locks.filter(
    (l): l is Exclude<LockSpec, { readonly kind: "advisoryLock" }> => l.kind !== "advisoryLock",
  );
  const advisoryLocks = locks.filter(
    (l): l is Extract<LockSpec, { readonly kind: "advisoryLock" }> => l.kind === "advisoryLock",
  );
  const touches = new Set(transition.touchesTables);

  for (const inv of transition.graph.spec.invariants) {
    if (inv.kind === "counterOnAnchor") {
      if (scopeKind === "invite") continue;
      if (!touches.has(inv.sourceTable)) continue;
      anchors.push(tableAnchor(transition.graph, inv.sourceTable, inv.anchorTable));
      const anchorLocks = rowLocks.filter((l) => l.table === inv.anchorTable);
      if (anchorLocks.length === 0) {
        throw new PgCanonInvariantError(
          "PGCANON_MISSING_ANCHOR_LOCK",
          `Transition "${transition.name}" touches counter-covered table "${inv.sourceTable}" without pre-locking anchor "${inv.anchorTable}"`,
        );
      }
      if (!anchorLocks.some((l) => WRITE_LOCK_STRENGTHS.has(rowLockStrength(l)))) {
        throw new PgCanonInvariantError(
          "PGCANON_WEAK_ANCHOR_LOCK",
          `Transition "${transition.name}" locks counter anchor "${inv.anchorTable}" without write strength (FOR NO KEY UPDATE / FOR UPDATE required, FOR SHARE allows concurrent counter writers)`,
        );
      }
      continue;
    }

    if (inv.kind !== "footprint" || effectiveIsolation === "SERIALIZABLE") continue;
    const touchedCovered = inv.covers.filter((t) => touches.has(t));
    if (touchedCovered.length === 0) continue;
    const writesAggregateRoot = inv.covers[0] !== undefined && touches.has(inv.covers[0]);

    if (inv.anchor.startsWith("advisory:")) {
      const expectedKey = resolveFootprintAnchorKey(
        inv.anchor.slice("advisory:".length),
        runtime,
        inv.name,
      );
      const matching = advisoryLocks.filter((l) => l.key === expectedKey);
      if (matching.length === 0) {
        throw new PgCanonInvariantError(
          "PGCANON_MISSING_FOOTPRINT_ANCHOR",
          `Transition "${transition.name}" touches footprint "${inv.name}" tables [${touchedCovered.join(", ")}] without acquiring advisory anchor "${inv.anchor}" (expected key ${JSON.stringify(expectedKey)})`,
        );
      }
      if (writesAggregateRoot && !matching.some((l) => l.shared !== true)) {
        throw new PgCanonInvariantError(
          "PGCANON_SHARED_FOOTPRINT_ANCHOR",
          `Transition "${transition.name}" writes footprint "${inv.name}" aggregate root "${inv.covers[0] ?? ""}" and must hold advisory anchor "${inv.anchor}" exclusively (not shared)`,
        );
      }
      continue;
    }

    const anchorTable = inv.anchor.startsWith("table:")
      ? inv.anchor.slice("table:".length)
      : inv.anchor;
    for (const source of touchedCovered)
      anchors.push(tableAnchor(transition.graph, source, anchorTable));
    const anchorLocks = rowLocks.filter((l) => l.table === anchorTable);
    if (anchorLocks.length === 0) {
      throw new PgCanonInvariantError(
        "PGCANON_MISSING_FOOTPRINT_ANCHOR",
        `Transition "${transition.name}" touches footprint "${inv.name}" tables [${touchedCovered.join(", ")}] without locking anchor table "${anchorTable}"`,
      );
    }
    if (
      writesAggregateRoot &&
      !anchorLocks.some((l) => WRITE_LOCK_STRENGTHS.has(rowLockStrength(l)))
    ) {
      throw new PgCanonInvariantError(
        "PGCANON_WEAK_ANCHOR_LOCK",
        `Transition "${transition.name}" writes footprint "${inv.name}" aggregate root and must lock anchor table "${anchorTable}" with write strength`,
      );
    }
  }
  return anchors;
}

export async function getBackendPidOnConn(conn: PgConnection): Promise<number> {
  const res = await conn.query<{ readonly pid: string }>(
    "SELECT pg_catalog.pg_backend_pid()::text AS pid",
  );
  return Number.parseInt(res.rows[0]?.pid ?? "0", 10);
}

type LockRow = Readonly<Record<string, string | null>>;

/** Return only the projection requested by this lock. Keep all matching evidence private. */
function projectLockRow(lock: LockSpec, row: LockRow): LockRow {
  if (lock.kind === "advisoryLock") return row;
  if (!lock.selectColumns?.length) return { locked: "1" };
  return Object.fromEntries(lock.selectColumns.map((col) => [col, row[col] ?? null]));
}

export async function executeLocksOnConn(
  conn: PgConnection,
  graph: Graph,
  operation: string,
  locks: readonly LockSpec[],
  anchors: readonly TableAnchor[],
  scope: AnyScope,
  runtime: ScopeRuntimeContext,
  onBodyQuery: () => void,
  onTrace?: (event: SqlTraceEvent) => void,
  strictDeclaredOrder = false,
): Promise<
  | {
      readonly ok: true;
      readonly rows: readonly (readonly LockRow[])[];
      readonly heldLocks: readonly HeldLock[];
    }
  | { readonly ok: false; readonly reason: { readonly kind: "NotFound" } }
> {
  const anchorColumns = new Map<string, Set<string>>();
  for (const anchor of anchors) {
    const columns = anchorColumns.get(anchor.anchorTable) ?? new Set<string>();
    for (const name of anchor.foreignKey?.referencesColumns ?? []) columns.add(name);
    anchorColumns.set(anchor.anchorTable, columns);
  }
  const plan = planLockOrderWithIndices(graph, locks, { strictDeclaredOrder });
  const groups = compileGroupedLocks(graph, plan, scope, runtime, operation, anchorColumns);
  const acquired: LockRow[][] = locks.map(() => []);
  for (const { statement, members, matches } of groups) {
    onTrace?.({
      operation,
      label: statement.label,
      sql: statement.sql,
      redactedParams: statement.redactedParams,
      phase: "body",
    });
    onBodyQuery();
    const result = await conn.query<LockRow>(statement.sql, statement.params);
    if (matches === undefined) {
      for (const member of members) acquired[member.originalIndex] = [...result.rows];
    } else {
      const found = new Set<number>();
      for (const row of result.rows) {
        const slots: unknown = JSON.parse(row[matches.alias] ?? "null");
        if (!Array.isArray(slots) || slots.length === 0) {
          throw new PgCanonInvariantError(
            "PGCANON_LOCK_RESULT",
            "Grouped lock row has no matching request",
          );
        }
        const owners = new Set<number>();
        for (const slot of slots) {
          const owner = matches.owners[slot - 1];
          if (!Number.isSafeInteger(slot) || owner === undefined) {
            throw new PgCanonInvariantError(
              "PGCANON_LOCK_RESULT",
              "Grouped lock row has an invalid request ordinal",
            );
          }
          found.add(slot - 1);
          owners.add(owner);
        }
        for (const owner of owners) acquired[owner]?.push(row);
      }
      for (const [index, owner] of matches.owners.entries()) {
        const lock = locks[owner];
        if (lock?.kind === "lockPeers" && anchorColumns.has(lock.table) && !found.has(index)) {
          throw new PgCanonInvariantError(
            "PGCANON_ANCHOR_LOCK_CARDINALITY",
            `lockPeers on anchor "${lock.table}" did not acquire every requested key`,
          );
        }
      }
    }
    for (const { lock, originalIndex } of members) {
      const count = acquired[originalIndex]?.length ?? 0;
      if (lock.kind === "scopeLock") {
        if (lock.assertExactlyOne !== false && count !== 1) {
          throw new PgCanonInvariantError(
            "PGCANON_ANCHOR_LOCK_CARDINALITY",
            `scopeLock on "${lock.table}" expected exactly 1 row, got ${count}`,
          );
        }
        if (count === 0) return { ok: false, reason: { kind: "NotFound" } };
      }
    }
  }
  const heldLocks = locks.map((lock, index) => ({ ...lock, acquiredRows: acquired[index] ?? [] }));
  return {
    ok: true,
    heldLocks,
    rows: heldLocks.map((lock) => lock.acquiredRows.map((row) => projectLockRow(lock, row))),
  };
}
