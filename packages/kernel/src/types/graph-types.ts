/**
 * Core invariant: Quarantined TypeScript type machinery for `Graph`, kept shallow
 * and lazy so a synthetic 200-table graph stays well under the 250k instantiation
 * / 2.5s `tsc --extendedDiagnostics` budget while statically banning `update` and
 * `delete` write surfaces on `appendOnly` and `appendOnlyWithRetention` tables.
 */

import type { PgCodec } from "../codecs.js";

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

export type PrivilegeAction = "SELECT" | "INSERT" | "UPDATE" | "DELETE" | "TRUNCATE";

export interface RoleTableGrant {
  readonly select?: boolean | readonly string[];
  readonly insert?: boolean | readonly string[];
  readonly update?: boolean | readonly string[];
  readonly delete?: boolean;
}

export type TableGrantMatrix = Readonly<Partial<Record<RoleName, RoleTableGrant>>>;

export interface ColumnDef<
  TValue = unknown,
  TNullable extends boolean = false,
  THasDefault extends boolean = false,
  TVisibleTo extends readonly string[] | undefined = undefined,
  TSensitive extends boolean = false,
> {
  readonly codec: PgCodec<TValue, unknown>;
  readonly isNullable: TNullable;
  readonly hasDefault: THasDefault;
  readonly isGenerated: boolean;
  readonly allowedRoles: TVisibleTo;
  readonly isSensitive: TSensitive;
  readonly check?: string;
}

export type AnyColumnDef = ColumnDef<
  // biome-ignore lint/suspicious/noExplicitAny: covariant type erasure in column map constraint
  any,
  boolean,
  boolean,
  readonly string[] | undefined,
  boolean
>;

export type ForeignKeyDeleteAction = "NO ACTION" | "RESTRICT" | "CASCADE" | "SET NULL";

export interface ForeignKeySpec {
  readonly name: string;
  readonly columns: readonly string[];
  readonly referencesTable: string;
  readonly referencesColumns: readonly string[];
  readonly onDelete: ForeignKeyDeleteAction;
}

export interface UniqueConstraintSpec {
  readonly name: string;
  readonly columns: readonly string[];
  readonly nullsNotDistinct?: boolean;
  readonly deferrable?: "IMMEDIATE" | "DEFERRED";
}

export interface CheckConstraintSpec {
  readonly name: string;
  readonly expression?: string;
}

export interface IndexContractSpec {
  readonly name: string;
  readonly columns: readonly string[];
  readonly unique?: boolean;
  readonly where?: string;
  readonly using?: "btree" | "gin";
}

export interface TriggerContractSpec {
  readonly name: string;
  readonly functionName: string;
  readonly timing: "BEFORE" | "AFTER";
  readonly events: readonly ("INSERT" | "UPDATE" | "DELETE" | "TRUNCATE")[];
  readonly deferrable?: "IMMEDIATE" | "DEFERRED";
  /**
   * `FOR EACH ROW` / `FOR EACH STATEMENT`. When omitted, `verifySchema` only pins
   * TRUNCATE triggers to STATEMENT and `emitCatalogGuards` emits ROW (STATEMENT for TRUNCATE).
   */
  readonly level?: "ROW" | "STATEMENT";
  /** Statement-level transition tables (`REFERENCING NEW TABLE AS ... OLD TABLE AS ...`). */
  readonly referencing?: { readonly newTable?: string; readonly oldTable?: string };
  /** Constraint names raised by the trigger function (guard triggers must target a raising function). */
  readonly raisedConstraints?: readonly string[];
}

export interface TableDef<
  TName extends string = string,
  TColumns extends Readonly<Record<string, AnyColumnDef>> = Readonly<Record<string, AnyColumnDef>>,
  TScope extends TableScope = TableScope,
  TLifecycle extends TableLifecycle = TableLifecycle,
> {
  readonly name: TName;
  readonly schema: string;
  readonly owner: RoleName;
  readonly scope: TScope;
  readonly lifecycle: TLifecycle;
  readonly columns: TColumns;
  readonly primaryKey: readonly string[];
  readonly grants: TableGrantMatrix;
  readonly foreignKeys: readonly ForeignKeySpec[];
  readonly uniques: readonly UniqueConstraintSpec[];
  readonly checks: readonly CheckConstraintSpec[];
  readonly indexes: readonly IndexContractSpec[];
  readonly triggers: readonly TriggerContractSpec[];
  /** True when `app_web` holds zero direct DML (mutations strictly via `definerTransition` RPCs). */
  readonly definerOnly?: boolean;
  /** Declares a 1:1 secret companion table (PK=FK to parent, narrower FORCE RLS, LEFT JOIN in Projection). */
  readonly companionOf?: { readonly table: string };
}

export type AnyTableDef = TableDef<
  string,
  Readonly<Record<string, AnyColumnDef>>,
  TableScope,
  TableLifecycle
>;

export type GraphTables = Readonly<Record<string, AnyTableDef>>;

export interface RelationDef {
  readonly kind: "one" | "many";
  readonly fromTable: string;
  readonly fromColumns: readonly string[];
  readonly toTable: string;
  readonly toColumns: readonly string[];
  /** True only when FK is NOT NULL, tenant-composite, and target RLS is implied by source RLS. */
  readonly innerJoinSafe?: boolean;
}

export type GraphRelations = Readonly<Record<string, Readonly<Record<string, RelationDef>>>>;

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

export type PolicyCommand = "SELECT" | "INSERT" | "UPDATE" | "DELETE" | "ALL";

export interface PolicyDef {
  readonly name: string;
  readonly table: string;
  readonly permissive: boolean;
  readonly command: PolicyCommand;
  readonly roles: readonly RoleName[];
  readonly using?: string;
  readonly withCheck?: string;
}

export interface RoleSpec {
  readonly name: RoleName;
  readonly login: boolean;
  readonly bypassRls: boolean;
  readonly settings?: Readonly<Record<string, string>>;
}

export interface FunctionSpec {
  readonly schema: string;
  readonly name: string;
  readonly argTypes: readonly string[];
  readonly owner: RoleName;
  readonly securityDefiner: boolean;
  readonly searchPath: readonly string[];
  readonly executeRoles: readonly RoleName[];
  /** Constraint names raised via `RAISE EXCEPTION ... USING ERRCODE = ..., CONSTRAINT = '...'`. */
  readonly raisedConstraints?: readonly string[] | undefined;
  /** Optional lowercase hex SHA-256 of the whitespace-normalized function body (`prosrc`). */
  readonly bodySha256?: string | undefined;
}

export interface ViewSpec {
  readonly schema: string;
  readonly name: string;
  readonly owner: RoleName;
  readonly securityInvoker: true;
  readonly selectRoles: readonly RoleName[];
}

export interface ReceiptStoreSpec {
  readonly table?: string;
  readonly uniqueConstraint?: string;
}

export interface GraphSpec<
  TInvariants extends readonly GraphInvariant[] = readonly GraphInvariant[],
> {
  readonly relations: GraphRelations;
  readonly invariants: TInvariants;
  readonly policies: readonly PolicyDef[];
  readonly roles: readonly RoleSpec[];
  readonly functions: readonly FunctionSpec[];
  readonly views: readonly ViewSpec[];
  /** Optional explicit lock-rank DAG across orthogonal root tables (checked by Transition compiler). */
  readonly lockOrder: readonly string[];
  readonly receipts?: ReceiptStoreSpec | undefined;
  readonly triggerConstraints: readonly {
    readonly constraint: string;
    readonly table: string;
    readonly triggerName: string;
  }[];
}

export interface Graph<
  TTables extends GraphTables = GraphTables,
  TInvariants extends readonly GraphInvariant[] = readonly GraphInvariant[],
> {
  readonly tables: TTables;
  readonly spec: GraphSpec<TInvariants>;
}

// ---------------------------------------------------------------------------
// Lazy Row & Write-Surface Type Inference (quarantined, shallow, O(cols) per table)
// ---------------------------------------------------------------------------
type ColumnValue<C> =
  C extends ColumnDef<infer V, infer N, boolean, readonly string[] | undefined, boolean>
    ? N extends true
      ? V | null
      : V
    : never;

export type RowOf<TTable extends AnyTableDef> = {
  readonly [K in keyof TTable["columns"]]: ColumnValue<TTable["columns"][K]>;
};

type RequiredInsertKeys<TCols extends Readonly<Record<string, AnyColumnDef>>> = {
  [K in keyof TCols]: TCols[K] extends ColumnDef<
    unknown,
    infer N,
    infer D,
    readonly string[] | undefined,
    boolean
  >
    ? N extends true
      ? never
      : D extends true
        ? never
        : K
    : never;
}[keyof TCols];

export type InsertRowOf<TTable extends AnyTableDef> = {
  readonly [K in RequiredInsertKeys<TTable["columns"]>]: ColumnValue<TTable["columns"][K]>;
} & {
  readonly [K in Exclude<keyof TTable["columns"], RequiredInsertKeys<TTable["columns"]>>]?:
    | ColumnValue<TTable["columns"][K]>
    | undefined;
};

/**
 * Statically omits `update`/`delete` on `appendOnly` and `appendOnlyWithRetention`
 * tables (`UpdateRowOf` resolves to `never`, and `WriteSurfaceOf` exposes `insert` only).
 */
export type UpdateRowOf<TTable extends AnyTableDef> = TTable["lifecycle"]["kind"] extends
  | "appendOnly"
  | "appendOnlyWithRetention"
  ? never
  : { readonly [K in keyof TTable["columns"]]?: ColumnValue<TTable["columns"][K]> | undefined };

export type WriteSurfaceOf<TTable extends AnyTableDef> = TTable["lifecycle"]["kind"] extends
  | "appendOnly"
  | "appendOnlyWithRetention"
  ? { readonly insert: InsertRowOf<TTable> }
  : TTable["lifecycle"]["kind"] extends "queue"
    ? {
        readonly insert: InsertRowOf<TTable>;
        readonly claim: { readonly limit: number; readonly leaseSeconds: number };
      }
    : {
        readonly insert: InsertRowOf<TTable>;
        readonly update: UpdateRowOf<TTable>;
        readonly delete: true;
      };
