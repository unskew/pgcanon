/**
 * Core invariant: Pure, zero-runtime type definitions shared across
 * `@pgcanon/tx`, `@pgcanon/verify`, `@pgcanon/pgtest`, and `@pgcanon/kernel`
 * with zero runtime cross-coupling.
 */

import type { AnyPgCodec } from "./codecs.js";

export type RoleName =
  | "migrator"
  | "app_web"
  | "app_worker"
  | "invariant_owner"
  | "audit_writer"
  | "retention_owner"
  | "purge_owner"
  | "search_owner"
  | (string & {});

export type ScopeKind =
  "user" | "tenant" | "invite" | "share" | "worker" | "system" | "guest" | "actor";

export type TableScope =
  | {
      readonly kind: "tenant";
      readonly tenantKey?: "tenant_id" | "id" | (string & {});
    }
  | {
      readonly kind: "principal";
      readonly userKey: "id" | "user_id" | (string & {});
      readonly coMemberHelper?: string;
    }
  | { readonly kind: "system" }
  | { readonly kind: "sink"; readonly tenantKey?: "tenant_id" | (string & {}) | undefined }
  | { readonly kind: "global"; readonly public: boolean }
  | { readonly kind: "world"; readonly readPolicy: "public" | "custom" };

/** @internal Legacy kernel Graph table scope (retained for private `@pgcanon/kernel`). */
export type KernelTableScope =
  | (Extract<TableScope, { readonly kind: "tenant" }> & {
      readonly memberUserBridge?: boolean;
      readonly tokenPolicy?: "invite" | "share";
      readonly polymorphicReceipts?: boolean;
    })
  | Exclude<TableScope, { readonly kind: "tenant" }>;

/** @internal Legacy kernel Graph lifecycle (retained for private `@pgcanon/kernel`). */
export type TableLifecycle =
  | { readonly kind: "mutable" }
  | { readonly kind: "softArchivable"; readonly archivedAtColumn: string }
  | { readonly kind: "appendOnly" }
  | {
      readonly kind: "appendOnlyWithRetention";
      readonly minAgeDays: number;
      readonly actor: string;
      readonly ageColumn: string;
      readonly pruneFunction: string;
    }
  | {
      readonly kind: "queue";
      readonly claimable: true;
      readonly mode?: "standard" | "appendOnly" | "coalescing";
      readonly revColumn?: string;
      readonly retentionDays: number;
      readonly ageColumn: string;
      readonly mutableDeliveryColumns: readonly string[];
      readonly pruneFunction: string;
    };

export type PolicyCommand = "SELECT" | "INSERT" | "UPDATE" | "DELETE" | "ALL";

export interface ReceiptStoreSpec {
  readonly table?: string;
  readonly uniqueConstraint?: string;
}

export interface StateMachineInvariant {
  readonly kind: "states";
  readonly table: string;
  readonly column: string;
  readonly initial?: readonly string[] | undefined;
  readonly transitions?: Readonly<Record<string, readonly string[]>> | undefined;
  readonly freezeAfter?: readonly string[] | undefined;
  /** When true, forbids updating any non-state column from creation and forbids DELETE/TRUNCATE. */
  readonly freezePayload?: boolean | undefined;
  readonly constraintName: string;
  readonly triggerName: string;
}

/** @internal Full-kernel state-machine invariant requiring initial/transition maps. */
export interface KernelStateMachineInvariant extends StateMachineInvariant {
  readonly initial: readonly string[];
  readonly transitions: Readonly<Record<string, readonly string[]>>;
}

export interface CounterAnchorInvariant {
  readonly kind: "counterOnAnchor";
  readonly name: string;
  readonly anchorTable: string;
  readonly counterColumn: string;
  readonly sourceTable: string;
  readonly ownerRole: RoleName;
  readonly triggerName: string;
  readonly constraintName: string;
}

/** @internal Full-kernel counter-on-anchor invariant adding compiler/reconciler SQL metadata. */
export interface KernelCounterAnchorInvariant extends CounterAnchorInvariant {
  readonly readPredicateSql: string;
  readonly recomputeSql: string;
}

export interface SetInvariant {
  readonly kind: "setInvariant";
  readonly name: string;
  readonly table: string;
  readonly triggerName: string;
  readonly constraintNames: readonly string[];
  readonly deferred: boolean;
}

/** @internal Private-kernel aggregate footprint invariant used by Transition compilation. */
export interface AggregateFootprintInvariant {
  readonly kind: "footprint";
  readonly name: string;
  readonly anchor: string;
  readonly covers: readonly string[];
  readonly errorCode: string;
}

export type OverlayInvariant = StateMachineInvariant | CounterAnchorInvariant | SetInvariant;

/** @internal Legacy full-kernel invariant union (retained for private `@pgcanon/kernel`). */
export type GraphInvariant =
  | KernelStateMachineInvariant
  | KernelCounterAnchorInvariant
  | SetInvariant
  | AggregateFootprintInvariant;

export type OverlayTableLifecycle =
  | { readonly kind: "mutable" }
  | { readonly kind: "softArchivable"; readonly archivedAtColumn?: string | undefined }
  | { readonly kind: "appendOnly" }
  | {
      readonly kind: "appendOnlyWithRetention";
      readonly minAgeDays?: number | undefined;
      readonly actor?: string | undefined;
      readonly ageColumn?: string | undefined;
      readonly pruneFunction?: string | undefined;
    }
  | {
      readonly kind: "queue";
      /** Standard delivery queue mode (default `"standard"`). */
      readonly mode?: "standard" | undefined;
      readonly revColumn?: undefined;
      readonly attemptedRevColumn?: undefined;
      readonly leaseEpochColumn?: string | undefined;
      readonly retentionDays?: number | undefined;
      readonly ageColumn?: string | undefined;
      readonly mutableDeliveryColumns?: readonly string[] | undefined;
      readonly pruneFunction?: string | undefined;
    }
  | {
      readonly kind: "queue";
      /** Coalescing work-queue mode (requires `revColumn` for revision-guarded completion). */
      readonly mode: "coalescing";
      readonly revColumn: string;
      readonly attemptedRevColumn?: string | undefined;
      readonly leaseEpochColumn?: string | undefined;
      readonly retentionDays?: number | undefined;
      readonly ageColumn?: string | undefined;
      readonly mutableDeliveryColumns?: readonly string[] | undefined;
      readonly pruneFunction?: string | undefined;
    };

export interface OverlayTableSpec {
  readonly scope: TableScope;
  readonly lifecycle?: OverlayTableLifecycle | undefined;
  /**
   * Optional table-wide canonical lock-ordering key matching the table's physical
   * `PRIMARY KEY` or a valid non-partial `UNIQUE` index (all columns `NOT NULL` and
   * B-tree orderable, verified by `verifyOverlay`). When declared, `acquireLocks` and
   * `compileOverlayLock` always lead `ORDER BY` with these columns in exact order across
   * every selector so concurrent transactions never acquire overlapping rows in opposing orders.
   */
  readonly primaryKey?: readonly string[] | undefined;
  /**
   * Optional codecs for `primaryKey` columns (required for `text`/`varchar` primary-key
   * columns so every lock selector emits identical `COLLATE "C"` ordering without depending
   * on call-site `keyCodecs` or `orderByCodecs`).
   */
  readonly primaryKeyCodecs?: Readonly<Record<string, AnyPgCodec>> | undefined;
  readonly visibleTo?: Readonly<Record<string, readonly ScopeKind[]>> | undefined;
  readonly sensitive?: readonly string[] | undefined;
  readonly companionOf?: string | undefined;
}

export interface SemanticOverlaySpec<
  TTables extends Readonly<Record<string, OverlayTableSpec>> = Readonly<
    Record<string, OverlayTableSpec>
  >,
  TDefaultSchema extends string = string,
> {
  readonly defaultSchema?: TDefaultSchema | undefined;
  readonly tables: TTables;
  readonly invariants?: readonly OverlayInvariant[] | undefined;
  readonly lockOrder?: readonly (readonly [string, string])[] | undefined;
  readonly receipts?: ReceiptStoreSpec | undefined;
  readonly trackedRoles?: readonly string[] | undefined;
  readonly runtimeRoles?: readonly string[] | undefined;
  /**
   * Non-runtime roles (e.g. a managed-PG IaC bootstrap admin) explicitly permitted
   * to hold `pg_auth_members` memberships in tracked owner roles (`migrator`,
   * `invariant_owner`, `audit_writer`, etc.) when diffing against an ephemeral
   * superuser-built reference DB. Runtime roles can never be allowlisted here.
   */
  readonly allowedRoleMembers?: readonly string[] | undefined;
  /**
   * Tables excluded from overlay `UNCLASSIFIED_TABLE` checks ONLY — they remain
   * structurally and privilege-diffed by `diffCatalogSnapshots`.
   */
  readonly unclassifiedTables?: readonly string[] | undefined;
  /**
   * Tables excluded from BOTH catalog diffing and overlay classification (e.g.
   * migration ledger tables such as `public._prisma_migrations`). Bootstrap secret
   * tables and kernel system/receipt tables are always catalog-diffed.
   */
  readonly ignoreTables?: readonly string[] | undefined;
  /** Schemas excluded from both catalog diffing and overlay classification (e.g. `drizzle`, `auth`). */
  readonly ignoreSchemas?: readonly string[] | undefined;
}

export interface SemanticOverlay<
  TTables extends Readonly<Record<string, OverlayTableSpec>> = Readonly<
    Record<string, OverlayTableSpec>
  >,
  TDefaultSchema extends string = string,
> {
  readonly spec: SemanticOverlaySpec<TTables, TDefaultSchema>;
  readonly tables: ReadonlyMap<string, OverlayTableSpec>;
  readonly ignoreTables: ReadonlySet<string>;
  readonly unclassifiedTables?: ReadonlySet<string> | undefined;
  readonly ignoreSchemas?: ReadonlySet<string> | undefined;
}

export type VerifySeverity = "error" | "warning";
export type VerifyCategory = "security" | "integrity" | "drift";
export type VerifyMode = "exact" | "compatible";

export interface VerifyDiagnostic {
  readonly severity: VerifySeverity;
  readonly category: VerifyCategory;
  readonly code: string;
  readonly object: string;
  readonly message: string;
  readonly remediationSql: string;
}

export type LockStrength =
  "FOR NO KEY UPDATE" | "FOR UPDATE" | "FOR SHARE" | "FOR NO KEY UPDATE SKIP LOCKED";

export type TransitionIsolation = "READ COMMITTED" | "SERIALIZABLE";

export interface IdempotencyDescriptor {
  readonly key: string;
  readonly scope?: "principal" | "shared";
  readonly canonicalInput: unknown;
  readonly outcomeSchemaVersion?: number;
}

/** Shared SQL migration step contract used by `@pgcanon/core`, `@pgcanon/pgtest`, and `@pgcanon/verify`. */
export interface SqlMigrationStep {
  readonly name: string;
  readonly sql: string;
  /** Role executing this step in template/reference runners: `"admin"` (default) or `"migrator"`. */
  readonly runAs?: "admin" | "migrator" | undefined;
  /**
   * Optional explicit migration execution mode (default `"auto"`).
   * - `"transactional"`: executes the script as a single Simple Query call.
   * - `"statement-by-statement"`: splits top-level statements and runs each individually.
   */
  readonly executionMode?: "auto" | "transactional" | "statement-by-statement" | undefined;
}
