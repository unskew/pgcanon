/**
 * Core invariant: Pure, zero-runtime type definitions shared across
 * `@pgcanon/tx`, `@pgcanon/verify`, and `@pgcanon/kernel` so active packages
 * share overlay, scope, lifecycle, invariant, diagnostic, and transaction
 * contract types with zero runtime cross-coupling.
 */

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
      readonly tenantKey?: "tenant_id" | "id";
      readonly memberUserBridge?: boolean;
      readonly tokenPolicy?: "invite" | "share";
      readonly polymorphicReceipts?: boolean;
    }
  | {
      readonly kind: "principal";
      readonly userKey: "id";
      readonly coMemberHelper?: string;
    }
  | { readonly kind: "system" }
  | { readonly kind: "sink" }
  | { readonly kind: "global"; readonly public: boolean }
  | { readonly kind: "world"; readonly readPolicy: "public" | "custom" };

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
      readonly mode?: "appendOnly" | "coalescing";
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
  readonly initial: readonly string[];
  readonly transitions: Readonly<Record<string, readonly string[]>>;
  readonly freezeAfter?: readonly string[];
  /** When true, forbids updating any non-state column from creation and forbids DELETE/TRUNCATE. */
  readonly freezePayload?: boolean;
  readonly constraintName: string;
  readonly triggerName: string;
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

export interface AggregateFootprintInvariant {
  readonly kind: "footprint";
  readonly name: string;
  readonly anchor: string;
  readonly covers: readonly string[];
  readonly errorCode: string;
}

export type GraphInvariant =
  StateMachineInvariant | CounterAnchorInvariant | SetInvariant | AggregateFootprintInvariant;

export interface OverlayTableSpec {
  readonly scope: TableScope;
  readonly lifecycle?: TableLifecycle | undefined;
  readonly visibleTo?: Readonly<Record<string, readonly ScopeKind[]>> | undefined;
  readonly sensitive?: readonly string[] | undefined;
  readonly companionOf?: string | undefined;
}

export interface SemanticOverlaySpec {
  readonly defaultSchema?: string | undefined;
  readonly tables: Readonly<Record<string, OverlayTableSpec>>;
  readonly invariants?: readonly GraphInvariant[] | undefined;
  readonly lockOrder?: readonly (readonly [string, string])[] | undefined;
  readonly receipts?: ReceiptStoreSpec | undefined;
  readonly trackedRoles?: readonly string[] | undefined;
  readonly runtimeRoles?: readonly string[] | undefined;
  readonly ignoreTables?: readonly string[] | undefined;
}

export interface SemanticOverlay {
  readonly spec: SemanticOverlaySpec;
  readonly tables: ReadonlyMap<string, OverlayTableSpec>;
  readonly ignoreTables: ReadonlySet<string>;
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
