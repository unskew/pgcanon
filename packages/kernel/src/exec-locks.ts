/**
 * Core invariant: Pre-write counter/footprint anchor verification and canonical
 * ordered lock execution (`scopeLock`, `advisoryLock`, `lockPeers`) using zero
 * domain literals, strict `assertExactlyOne` defaults, and `pg_backend_pid()`.
 */

import { compileLockStatement } from "./compile-write.js";
import type { PgConnection } from "./driver.js";
import { PgCanonInvariantError } from "./errors.js";
import type { AnyScope } from "./scopes.js";
import type { ScopeRuntimeContext } from "./types/projection-types.js";
import type {
  AnyTransition,
  LockSpec,
  SqlTraceEvent,
  TransitionIsolation,
} from "./types/transition-types.js";

const ANCHOR_PLACEHOLDER_RE = /<([a-z_]+)>/g;
const WRITE_LOCK_STRENGTHS = new Set(["FOR NO KEY UPDATE", "FOR UPDATE"]);

function lockStrengthOf(lock: Exclude<LockSpec, { readonly kind: "advisoryLock" }>): string {
  return lock.kind === "scopeLock" ? (lock.strength ?? "FOR NO KEY UPDATE") : lock.strength;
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
): void {
  if (transition.tier === "definer") return;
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
      const anchorLocks = rowLocks.filter((l) => l.table === inv.anchorTable);
      if (anchorLocks.length === 0) {
        throw new PgCanonInvariantError(
          "PGCANON_MISSING_ANCHOR_LOCK",
          `Transition "${transition.name}" touches counter-covered table "${inv.sourceTable}" without pre-locking anchor "${inv.anchorTable}"`,
        );
      }
      if (!anchorLocks.some((l) => WRITE_LOCK_STRENGTHS.has(lockStrengthOf(l)))) {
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
    const anchorLocks = rowLocks.filter((l) => l.table === anchorTable);
    if (anchorLocks.length === 0) {
      throw new PgCanonInvariantError(
        "PGCANON_MISSING_FOOTPRINT_ANCHOR",
        `Transition "${transition.name}" touches footprint "${inv.name}" tables [${touchedCovered.join(", ")}] without locking anchor table "${anchorTable}"`,
      );
    }
    if (
      writesAggregateRoot &&
      !anchorLocks.some((l) => WRITE_LOCK_STRENGTHS.has(lockStrengthOf(l)))
    ) {
      throw new PgCanonInvariantError(
        "PGCANON_WEAK_ANCHOR_LOCK",
        `Transition "${transition.name}" writes footprint "${inv.name}" aggregate root and must lock anchor table "${anchorTable}" with write strength`,
      );
    }
  }
}

export async function getBackendPidOnConn(conn: PgConnection): Promise<number> {
  const res = await conn.query<{ readonly pid: string }>(
    "SELECT pg_catalog.pg_backend_pid()::text AS pid",
  );
  return Number.parseInt(res.rows[0]?.pid ?? "0", 10);
}

export async function executeLocksOnConn(
  conn: PgConnection,
  transition: AnyTransition,
  orderedLocks: readonly LockSpec[],
  scope: AnyScope,
  runtime: ScopeRuntimeContext,
  onBodyQuery: () => void,
  onTrace?: (event: SqlTraceEvent) => void,
): Promise<
  | {
      readonly ok: true;
      readonly rows: readonly (readonly Readonly<Record<string, string | null>>[])[];
    }
  | { readonly ok: false; readonly reason: { readonly kind: "NotFound" } }
> {
  const lockedRows: (readonly Readonly<Record<string, string | null>>[])[] = [];
  for (const lock of orderedLocks) {
    const stmt = compileLockStatement(transition.graph, lock, scope, runtime, transition.name);
    onTrace?.({
      operation: transition.name,
      label: stmt.label,
      sql: stmt.sql,
      redactedParams: stmt.redactedParams,
      phase: "body",
    });
    onBodyQuery();
    const res = await conn.query<Readonly<Record<string, string | null>>>(stmt.sql, stmt.params);
    if (lock.kind === "scopeLock") {
      // Default `assertExactlyOne: true` (fail closed); opt out explicitly for NotFound semantics.
      const assertExactlyOne = lock.assertExactlyOne ?? true;
      if (assertExactlyOne && res.rows.length !== 1) {
        throw new PgCanonInvariantError(
          "PGCANON_ANCHOR_LOCK_CARDINALITY",
          `scopeLock on "${lock.table}" expected exactly 1 row, got ${String(res.rows.length)}`,
        );
      }
      if (!assertExactlyOne && res.rows.length === 0) {
        return { ok: false, reason: { kind: "NotFound" } };
      }
    }
    lockedRows.push(res.rows);
  }
  return { ok: true, rows: lockedRows };
}
