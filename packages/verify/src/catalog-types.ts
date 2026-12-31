/**
 * Core invariant: Pure catalog snapshot data structures and deterministic
 * PostgreSQL wire-value parsers shared by `introspectCatalogRaw`,
 * `diffCatalogSnapshots`, `verifyOverlay`, and kernel verifiers. Zero I/O or
 * `pg` imports.
 *
 * Relations are keyed by schema-qualified names (`qualifiedName(schema, name)`)
 * in every privilege matrix so multi-schema catalogs never collide.
 */

import {
  PgCanonInvariantError,
  type PolicyCommand,
  type VerifyDiagnostic,
  type VerifyMode,
} from "@pgcanon/core";

export interface CatalogSchemaInfo {
  readonly name: string;
  readonly owner: string;
  readonly hasPublicUsage: boolean;
  readonly hasPublicCreate: boolean;
  readonly usageByRole: Readonly<Record<string, boolean>>;
  /** The same for every tracked role, which `usageByRole` leaves out. */
  readonly usageByTrackedRole?: Readonly<Record<string, boolean>> | undefined;
  /** Every non-owner grant on this schema. */
  readonly grants?: readonly CatalogGrantInfo[] | undefined;
  /** Every normalized ACL entry on this schema (including owner; SQL NULL normalized via `acldefault`). */
  readonly explicitAcl?: readonly CatalogGrantInfo[] | undefined;
}

export interface CatalogTableInfo {
  readonly schema: string;
  readonly name: string;
  readonly owner: string;
  readonly rlsEnabled: boolean;
  readonly rlsForced: boolean;
  readonly hasPublicGrants: boolean;
  readonly hasPublicColumnGrants?: boolean | undefined;
  readonly comment: string | null;
  readonly isPartitioned: boolean;
  /** Deparsed partition key (`pg_get_partkeydef(c.oid)`) for partitioned parents, or null. */
  readonly partitionKey?: string | null | undefined;
  /** Relation persistence from `pg_class.relpersistence` (`"p"` permanent/logged, `"u"` unlogged). */
  readonly persistence?: "p" | "u" | undefined;
  /** Replica identity mode from `pg_class.relreplident` (`"d"` default, `"n"` nothing, `"f"` full, `"i"` index). */
  readonly replicaIdentity?: "d" | "n" | "f" | "i" | undefined;
  /** Ordinary (non-partition) inheritance parent relations (`quote_ident(schema).quote_ident(table)`) ordered by `pg_inherits.inhseqno`. */
  readonly inherits?: readonly string[] | undefined;
  /** Sorted distinct non-owner grantees (including `'PUBLIC'` and untracked roles) holding table or column grants. */
  readonly nonOwnerGrantees?: readonly string[] | undefined;
  /** Every table and column grant to a role other than the owner. */
  readonly grants?: readonly CatalogGrantInfo[] | undefined;
  /** Every normalized table and column ACL entry (including owner; SQL NULL `relacl` normalized via `acldefault`). */
  readonly explicitAcl?: readonly CatalogGrantInfo[] | undefined;
  /** Table storage/autovacuum relation options from `pg_class.reloptions`. */
  readonly reloptions?: readonly string[] | undefined;
  /** Physical tuple descriptor attribute count (`pg_class.relnatts`, including dropped/virtual column slots). */
  readonly physicalAttCount?: number | undefined;
}

export interface CatalogPartitionInfo {
  readonly schema: string;
  readonly name: string;
  readonly owner?: string | undefined;
  readonly parentSchema: string;
  readonly parentName: string;
  readonly rlsEnabled: boolean;
  readonly rlsForced: boolean;
  readonly directAppGrants: readonly string[];
  readonly hasPublicGrants?: boolean | undefined;
  readonly hasPublicColumnGrants?: boolean | undefined;
  /** Deparsed partition bound (`pg_get_expr(c.relpartbound, c.oid)`), or null. */
  readonly partitionBound?: string | null | undefined;
  /** True when this child partition is itself a partitioned table (`relkind = 'p'`). */
  readonly isPartitioned?: boolean | undefined;
  /** True when this child partition is a foreign table (`relkind = 'f'`). */
  readonly isForeign?: boolean | undefined;
  /** Deparsed partition key (`pg_get_partkeydef(c.oid)`) for sub-partitioned children, or null. */
  readonly partitionKey?: string | null | undefined;
  /** PostgreSQL `pg_partitioned_table.partstrat` (`"r"` range, `"l"` list, `"h"` hash) for sub-partitioned children. */
  readonly partitionStrategy?: "r" | "l" | "h" | null | undefined;
  /** True when `pg_partitioned_table.partexprs IS NOT NULL` (sub-partition key contains expressions). */
  readonly hasPartitionExpressions?: boolean | undefined;
  /** True when `pg_inherits.inhdetachpending` is true (unfinished `DETACH PARTITION CONCURRENTLY`). */
  readonly detachPending?: boolean | undefined;
  /** Relation persistence from `pg_class.relpersistence` (`"p"` permanent/logged, `"u"` unlogged). */
  readonly persistence?: "p" | "u" | undefined;
  /** Replica identity mode from `pg_class.relreplident` (`"d"` default, `"n"` nothing, `"f"` full, `"i"` index). */
  readonly replicaIdentity?: "d" | "n" | "f" | "i" | undefined;
  /** Partition storage/autovacuum relation options from `pg_class.reloptions`. */
  readonly reloptions?: readonly string[] | undefined;
  /** Physical tuple descriptor attribute count (`pg_class.relnatts`, including dropped/virtual column slots). */
  readonly physicalAttCount?: number | undefined;
  /** Sorted distinct non-owner grantees (including `'PUBLIC'` and untracked roles) holding table or column grants. */
  readonly nonOwnerGrantees?: readonly string[] | undefined;
  /** Every table and column grant to a role other than the owner. */
  readonly grants?: readonly CatalogGrantInfo[] | undefined;
  /** Every normalized partition and column ACL entry (including owner; SQL NULL `relacl` normalized via `acldefault`). */
  readonly explicitAcl?: readonly CatalogGrantInfo[] | undefined;
}

/** One privilege that an object's ACL gives (on `explicitAcl`, including the owner). */
export interface CatalogGrantInfo {
  /** The role, or `'PUBLIC'`. */
  readonly grantee: string;
  /** The role that gave it: a `REVOKE` takes away only what its own role granted. */
  readonly grantor: string;
  readonly privilege: string;
  /** True when the grant carries `WITH GRANT OPTION` (`aclexplode.is_grantable`). */
  readonly isGrantable?: boolean | undefined;
  /** Set for a grant on one column. */
  readonly column?: string | undefined;
}

/** A foreign table that is not a partition. PostgreSQL has no row-level security for these. */
export interface CatalogForeignTableInfo {
  readonly schema: string;
  readonly name: string;
  readonly owner: string;
  readonly hasPublicGrants: boolean;
  readonly hasPublicColumnGrants: boolean;
  readonly nonOwnerGrantees: readonly string[];
  readonly grants: readonly CatalogGrantInfo[];
  /** Every normalized foreign-table and column ACL entry (including owner). */
  readonly explicitAcl?: readonly CatalogGrantInfo[] | undefined;
}

export interface CatalogForeignChildInfo {
  readonly schema: string;
  readonly name: string;
  readonly parentSchema: string;
  readonly parentName: string;
}

export interface CatalogExtensionInfo {
  readonly name: string;
  readonly version: string;
  readonly schema: string;
  readonly owner: string;
  /** True when `pg_extension.extowner = 10` (the cluster's built-in bootstrap superuser OID). */
  readonly ownerIsBootstrapSuperuser?: boolean | undefined;
  /** Sorted canonical `type:identity` member strings from `pg_identify_object` for `deptype = 'e'`. */
  readonly members: readonly string[];
}

export interface CatalogIdentitySequenceInfo {
  /** Schema of the owned identity sequence (`pg_namespace.nspname`). */
  readonly schema?: string | undefined;
  /** Relation name of the owned identity sequence (`pg_class.relname`). */
  readonly name?: string | undefined;
  readonly dataType: string;
  readonly start: string;
  readonly increment: string;
  readonly minValue: string;
  readonly maxValue: string;
  readonly cache: string;
  readonly cycle: boolean;
  readonly persistence: "p" | "u";
  /**
   * Live sequence `last_value` read directly from the owned sequence relation.
   * Excluded from structural equality on matched columns; used only in
   * `compatible` mode to compute remaining capacity for extra IDENTITY columns.
   */
  readonly lastValue?: string | null | undefined;
  /** Live sequence `is_called` flag paired with `lastValue` (`false` after `RESTART WITH`). */
  readonly isCalled?: boolean | undefined;
  /** False when the introspecting role lacks `SELECT` privilege on the owned identity sequence. */
  readonly readable?: boolean | undefined;
}

export interface CatalogEnumInfo {
  readonly schema: string;
  readonly name: string;
  /** Ordered PostgreSQL enum labels sorted by `pg_enum.enumsortorder`. */
  readonly labels: readonly string[];
}

export interface CatalogDatabaseTempPrivs {
  /** Whether `PUBLIC` holds `TEMPORARY` privilege on the introspected database. */
  readonly publicHasTemp: boolean;
  /** Effective `TEMPORARY` privilege per tracked runtime role on the introspected database. */
  readonly byRole: Readonly<Record<string, boolean>>;
}

export interface CatalogViewInfo {
  readonly schema: string;
  readonly name: string;
  readonly owner: string;
  readonly reloptions: readonly string[];
  readonly definition?: string | undefined;
  /** Every grant to a role other than the owner. */
  readonly grants?: readonly CatalogGrantInfo[] | undefined;
  /** Every normalized view and column ACL entry (including owner; SQL NULL `relacl` normalized via `acldefault`). */
  readonly explicitAcl?: readonly CatalogGrantInfo[] | undefined;
  readonly hasPublicGrants?: boolean | undefined;
  readonly selectByRole?: Readonly<Record<string, boolean>> | undefined;
  /** Runtime roles holding INSERT, UPDATE, or DELETE privileges on this view. */
  readonly writeByRole?: Readonly<Record<string, boolean>> | undefined;
  /** Explicit view-column DEFAULT expressions (`ALTER VIEW ... ALTER COLUMN ... SET DEFAULT ...`). */
  readonly columnDefaults?: Readonly<Record<string, string>> | undefined;
  /** Relations this view's own query reads directly (tables, views, matviews, foreign tables). */
  readonly reads?: readonly { readonly schema: string; readonly name: string }[] | undefined;
}

export interface CatalogMatviewInfo {
  readonly schema: string;
  readonly name: string;
  readonly owner?: string | undefined;
  readonly definition?: string | undefined;
  readonly hasPublicGrants?: boolean | undefined;
  readonly selectByRole?: Readonly<Record<string, boolean>> | undefined;
  /** Whether the materialized view is currently populated/scannable (`pg_class.relispopulated`). */
  readonly populated?: boolean | undefined;
  /** Schema-qualified base tables reached directly or transitively through views/matviews. */
  readonly referencedTables: readonly string[];
  /** Storage parameters from `pg_class.reloptions` (e.g. `["fillfactor=70"]`). */
  readonly reloptions?: readonly string[] | undefined;
  /** Introspected columns (`pg_attribute` on `relkind = 'm'`) used for storage/compression and index boundedness verification. */
  readonly columns?: readonly CatalogColumnInfo[] | undefined;
  /** Sorted distinct non-owner grantees (including `'PUBLIC'` and untracked roles) holding table or column grants. */
  readonly nonOwnerGrantees?: readonly string[] | undefined;
  /** Every table and column grant to a role other than the owner. */
  readonly grants?: readonly CatalogGrantInfo[] | undefined;
  /** Every normalized matview and column ACL entry (including owner; SQL NULL `relacl` normalized via `acldefault`). */
  readonly explicitAcl?: readonly CatalogGrantInfo[] | undefined;
}

export interface CatalogColumnInfo {
  readonly schema: string;
  readonly table: string;
  readonly name: string;
  /** `format_type(atttypid, atttypmod)` rendered under `search_path = pg_catalog`. */
  readonly pgType: string;
  readonly notNull: boolean;
  readonly hasDefault: boolean;
  readonly generated: boolean;
  readonly defaultExpr?: string | null | undefined;
  readonly generatedKind?: "" | "s" | "v" | undefined;
  readonly identity?: "" | "a" | "d" | undefined;
  /** Column TOAST storage strategy from `pg_attribute.attstorage` (`"p"` PLAIN, `"e"` EXTERNAL, `"x"` EXTENDED, `"m"` MAIN). */
  readonly storage?: "p" | "e" | "x" | "m" | undefined;
  /** Column TOAST compression method from `pg_attribute.attcompression` (`""` default, `"p"` pglz, `"l"` lz4). */
  readonly compression?: "" | "p" | "l" | undefined;
  /** Direct `pg_type.typtype` for `pg_attribute.atttypid` (`"b"` base, `"e"` enum, `"d"` domain, `"c"` composite, `"r"` range, `"m"` multirange). */
  readonly typeKind?: string | undefined;
  /** Direct `pg_type.typlen` (positive fixed byte width, or `-1` varlena / `-2` cstring). */
  readonly typeLen?: number | undefined;
  /** Direct `pg_type.typalign` (`"c"` 1-byte, `"s"` 2-byte, `"i"` 4-byte, `"d"` 8-byte). */
  readonly typeAlign?: "c" | "s" | "i" | "d" | undefined;
  /** Schema (`pg_namespace.nspname`) of `pg_attribute.atttypid`. */
  readonly typeSchema?: string | undefined;
  /** Internal `pg_type.typname` of `pg_attribute.atttypid`. */
  readonly typeName?: string | undefined;
  /** `pg_attribute.atttypmod` (`-1` when unconstrained). */
  readonly typeMod?: number | undefined;
  /** True when the column type is a domain or wraps a domain (e.g. domain[] or nested domain). */
  readonly isDomain?: boolean | undefined;
  /** True when the column's direct type (not merely array element) is a PostgreSQL domain. */
  readonly isDirectDomain?: boolean | undefined;
  /** True when any domain in the column's type chain declares a `DEFAULT` (`typdefault IS NOT NULL`). */
  readonly domainHasDefault?: boolean | undefined;
  /** True when any domain in the column's type chain declares `NOT NULL` or `CHECK` constraints. */
  readonly domainHasConstraints?: boolean | undefined;
  /** Declarative options of the owned identity sequence (`pg_sequence`, plus live remaining-capacity state). */
  readonly identitySequence?: CatalogIdentitySequenceInfo | null | undefined;
  readonly collation?: string | null | undefined;
}

export interface CatalogPolicyInfo {
  readonly schema: string;
  readonly table: string;
  readonly name: string;
  readonly permissive: boolean;
  readonly command: PolicyCommand;
  readonly roles: readonly string[];
  readonly qual: string | null;
  readonly withCheck: string | null;
  /** Schema-qualified function names recorded in `pg_depend` for this policy expression. */
  readonly referencedFunctions?: readonly string[] | undefined;
}

export interface CatalogConstraintInfo {
  readonly schema: string;
  readonly table: string;
  readonly name: string;
  /** 'p' | 'f' | 'u' | 'c' | 'x' | 'n' (PG 18 NOT NULL) */
  readonly type: string;
  readonly validated: boolean;
  readonly enforced: boolean;
  readonly deferrable: boolean;
  readonly initDeferred: boolean;
  readonly deleteAction: string;
  /** `pg_constraint.confupdtype` ('a' | 'r' | 'c' | 'n' | 'd' | ' ') for foreign keys. */
  readonly updateAction?: string | undefined;
  /**
   * PG 15+ subset of referencing columns modified by `ON DELETE SET NULL (cols)`
   * or `ON DELETE SET DEFAULT (cols)` (`pg_constraint.confdelsetcols`). Empty/omitted
   * when `confdelsetcols IS NULL` (meaning all `columns` are affected).
   */
  readonly deleteSetColumns?: readonly string[] | undefined;
  readonly columns: readonly string[];
  readonly refSchema: string | null;
  readonly refTable: string | null;
  readonly refColumns: readonly string[];
  readonly definition: string;
  /** `pg_constraint.conislocal` (`false` when strictly inherited from a partitioned parent). */
  readonly isLocal?: boolean | undefined;
  /** Schema of parent constraint (`pg_constraint.conparentid`) when cloned for a partition. */
  readonly parentSchema?: string | null | undefined;
  /** Relation name of parent constraint (`pg_constraint.conparentid`) when cloned for a partition. */
  readonly parentTable?: string | null | undefined;
  /** Constraint name of parent constraint (`pg_constraint.conparentid`) when cloned for a partition. */
  readonly parentName?: string | null | undefined;
}

export interface CatalogIndexInfo {
  readonly schema: string;
  readonly table: string;
  readonly name: string;
  readonly valid: boolean;
  readonly ready: boolean;
  readonly unique: boolean;
  /** Access method (`btree`, `gin`, ...). */
  readonly method: string;
  /** Key columns in order (`""` for expression keys; INCLUDE columns excluded). */
  readonly columns: readonly string[];
  /** Non-key `INCLUDE` columns in order (`pg_index.indkey` entries past `indnkeyatts`). */
  readonly includeColumns?: readonly string[] | undefined;
  /** Deparsed partial-index predicate, or null. */
  readonly predicate: string | null;
  readonly definition: string;
  readonly backsConstraint?: boolean | undefined;
  /** `pg_index.indexprs IS NOT NULL` (true when any index key is an expression). */
  readonly hasExpressions?: boolean | undefined;
  /** True when the index is attached to a parent partitioned index via `pg_inherits`. */
  readonly isPartitionInherited?: boolean | undefined;
  /** True when `pg_index.indisreplident` marks this index as the relation's `REPLICA IDENTITY USING INDEX`. */
  readonly isReplicaIdentity?: boolean | undefined;
  /** True when `pg_index.indisclustered` marks this index as the relation's `CLUSTER ON` index. */
  readonly isClustered?: boolean | undefined;
  /**
   * For `hash` indexes, true when PostgreSQL's `pg_opclass` proves runtime hash function
   * support for every indexed column type (including recursive element/subtype/attribute
   * unwrapping for polymorphic `array_ops`, `range_ops`, `multirange_ops`, and `record_ops`,
   * catching e.g. `json[]` hash indexes that fail on non-null INSERT).
   */
  readonly hashOpsSupported?: boolean | undefined;
}

export type TriggerEvent = "INSERT" | "UPDATE" | "DELETE" | "TRUNCATE";

export interface CatalogTriggerInfo {
  readonly schema: string;
  readonly table: string;
  readonly name: string;
  readonly enabled: string;
  readonly deferrable: boolean;
  readonly initDeferred: boolean;
  readonly isConstraintTrigger: boolean;
  readonly timing: "BEFORE" | "AFTER" | "INSTEAD OF";
  readonly level: "ROW" | "STATEMENT";
  readonly events: readonly TriggerEvent[];
  readonly newTable: string | null;
  readonly oldTable: string | null;
  /** Schema-qualified trigger function name (`app.forbid_mutation`). */
  readonly functionName: string;
  /** Deparsed trigger definition via `pg_catalog.pg_get_triggerdef(t.oid)`. */
  readonly definition?: string | undefined;
  /** Deparsed `pg_trigger.tgqual` (`WHEN (...)` predicate) separate from trigger arguments, or `null` if unconditional. */
  readonly whenClause?: string | null | undefined;
  /** UPDATE OF target columns (pg_trigger.tgattr), empty for unrestricted UPDATE. */
  readonly updateOf?: readonly string[] | undefined;
  /** True when `pg_trigger.tgparentid <> 0` (inherited from a partitioned parent). */
  readonly isPartitionInherited?: boolean | undefined;
  /** Parent trigger name (`pg_trigger.tgparentid -> parent.tgname`) when inherited from a partitioned parent. */
  readonly parentTriggerName?: string | null | undefined;
}

/** Only an enabled, unconditional trigger can guard every mutation of this kind. */
export function isUnconditionalBeforeTrigger(
  trigger: CatalogTriggerInfo,
  event: TriggerEvent,
): boolean {
  return (
    (trigger.enabled === "O" || trigger.enabled === "A") &&
    trigger.timing === "BEFORE" &&
    trigger.events.includes(event) &&
    trigger.whenClause === null &&
    (event !== "UPDATE" || (trigger.updateOf?.length ?? 0) === 0)
  );
}

/** Internal PostgreSQL constraint trigger execution state (OID-free, keyed by constraint & relation). */
export interface CatalogConstraintTriggerInfo {
  readonly schema: string;
  readonly table: string;
  readonly constraintSchema: string;
  readonly constraintTable: string;
  readonly constraintName: string;
  /** Parent constraint coordinates (`conparentid`) when the constraint is a partition-cloned FK. */
  readonly parentConstraintSchema?: string | null | undefined;
  readonly parentConstraintTable?: string | null | undefined;
  readonly parentConstraintName?: string | null | undefined;
  /** Referenced relation coordinates (`confrelid`) for FK constraint triggers. */
  readonly refSchema?: string | null | undefined;
  readonly refTable?: string | null | undefined;
  readonly enabled: string;
  readonly timing: "BEFORE" | "AFTER" | "INSTEAD OF";
  readonly level: "ROW" | "STATEMENT";
  readonly events: readonly TriggerEvent[];
  readonly deferrable: boolean;
  readonly initDeferred: boolean;
  readonly functionName: string;
}

export interface CatalogRuleInfo {
  readonly schema: string;
  readonly table: string;
  readonly name: string;
  readonly event: string;
  readonly instead: boolean;
  readonly enabled: string;
  readonly definition: string;
}

export interface CatalogRoleInfo {
  readonly name: string;
  readonly login: boolean;
  readonly bypassRls: boolean;
  readonly superuser: boolean;
  readonly createRole: boolean;
  readonly createDb: boolean;
  readonly replication: boolean;
  /** Effective merged role settings (per-database overrides take precedence over global settings). */
  readonly settings: Readonly<Record<string, string>>;
  /** Cluster-global `ALTER ROLE ... SET` entries (`pg_db_role_setting.setdatabase = 0`). */
  readonly globalSettings?: Readonly<Record<string, string>> | undefined;
  /** Current-database `ALTER ROLE ... IN DATABASE ... SET` entries (`setdatabase = current_database()`). */
  readonly databaseSettings?: Readonly<Record<string, string>> | undefined;
}

export interface CatalogRoleMembershipInfo {
  readonly member: string;
  readonly granted: string;
  readonly adminOption?: boolean | undefined;
  readonly inheritOption?: boolean | undefined;
  readonly setOption?: boolean | undefined;
  /**
   * PG 16+: the roles that granted this membership, which `REVOKE ... GRANTED BY` must name.
   * For a CREATEROLE member, grants that only carry ADMIN are left out when another one
   * carries INHERIT or SET.
   */
  readonly grantors?: readonly string[] | undefined;
  /** PG 16+: the member has granted this role on, which a plain `REVOKE` refuses to undo. */
  readonly passedOn?: boolean | undefined;
}

export interface CatalogDefaultAclInfo {
  readonly role: string;
  readonly schema?: string | null | undefined;
  readonly objType: string;
  readonly acl: string;
  readonly grantsPublicExecute: boolean;
}

export interface CatalogFunctionInfo {
  readonly schema: string;
  readonly name: string;
  readonly identityArgs: string;
  /** For a procedure, its arguments with their modes, which tell it from one with the same types. */
  readonly procedureArgs?: string | undefined;
  readonly owner: string;
  readonly securityDefiner: boolean;
  readonly language: string;
  /** Function body source (`prosrc`), used for neutered-guard detection. */
  readonly source: string;
  readonly proconfig: readonly string[];
  readonly publicExecute: boolean;
  readonly executeByRole: Readonly<Record<string, boolean>>;
  /** Sorted distinct non-owner grantees (including `'PUBLIC'` and untracked roles) holding `EXECUTE`. */
  readonly nonOwnerExecuteGrantees?: readonly string[] | undefined;
  /** Every `EXECUTE` grant to a role other than the owner; a routine never granted has none. */
  readonly executeGrants?: readonly CatalogGrantInfo[] | undefined;
  /** Every normalized `EXECUTE` ACL entry (including owner and PUBLIC; SQL NULL `proacl` normalized via `acldefault`). */
  readonly explicitAcl?: readonly CatalogGrantInfo[] | undefined;
  readonly kind?: "f" | "p" | "w" | undefined;
  readonly leakproof?: boolean | undefined;
  readonly definition?: string | null | undefined;
  /** Dynamic shared library path (`pg_proc.probin`), relevant for C routines. */
  readonly probin?: string | null | undefined;
  /** `pg_proc.provolatile` (`'i'` | `'s'` | `'v'`). */
  readonly volatility?: string | undefined;
  /** `pg_proc.proparallel` (`'s'` | `'r'` | `'u'`). */
  readonly parallel?: string | undefined;
  /** `pg_proc.proisstrict` (`STRICT` / `RETURNS NULL ON NULL INPUT`). */
  readonly strict?: boolean | undefined;
  /** `pg_catalog.pg_get_function_result(p.oid)` (empty for procedures). */
  readonly returnType?: string | undefined;
}

/** Table-level privileges for one role (keys: SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER, MAINTAIN). */
export type TablePrivilegeFlags = Readonly<Record<string, boolean>>;

/** Effective per-column privileges (table-level grants imply every column). */
export interface ColumnPrivilegeSets {
  readonly SELECT: readonly string[];
  readonly INSERT: readonly string[];
  readonly UPDATE: readonly string[];
  readonly REFERENCES?: readonly string[] | undefined;
}

export interface CatalogPrivilegeMatrix {
  /** role -> schema -> holds CREATE */
  readonly schemaCreate: Readonly<Record<string, Readonly<Record<string, boolean>>>>;
  /** qualified table -> role -> table-level privilege flags */
  readonly tablePrivs: Readonly<Record<string, Readonly<Record<string, TablePrivilegeFlags>>>>;
  /** qualified table -> role -> effective column privilege sets */
  readonly columnPrivs: Readonly<Record<string, Readonly<Record<string, ColumnPrivilegeSets>>>>;
  /** qualified table -> role -> any-column privilege flags (SELECT, INSERT, UPDATE) */
  readonly anyColumnPrivs: Readonly<Record<string, Readonly<Record<string, TablePrivilegeFlags>>>>;
}

export interface CatalogSnapshot {
  /** Server `server_version_num`; snapshots are only comparable within one PostgreSQL major. */
  readonly serverVersionNum: number;
  /** Database name returned by `pg_catalog.current_database()` during introspection. */
  readonly currentDatabase?: string | undefined;
  /** PostgreSQL `block_size` in bytes (default 8192) used for exact heap tuple width checks. */
  readonly blockSize?: number | undefined;
  /** Non-system schemas present in the database (extension/temp/toast schemas excluded). */
  readonly schemas: readonly string[];
  readonly schemaDetails?: readonly CatalogSchemaInfo[] | undefined;
  /** Tracked runtime roles (LOGIN + NOBYPASSRLS) the privilege matrices were computed for. */
  readonly runtimeRoles: readonly string[];
  readonly tables: readonly CatalogTableInfo[];
  readonly partitions: readonly CatalogPartitionInfo[];
  /** Non-partition foreign tables (`relkind = 'f'`) attached to a parent table via `INHERITS`. */
  readonly foreignInheritanceChildren?: readonly CatalogForeignChildInfo[] | undefined;
  /** Foreign tables that are not partitions, for the audit; `pgcanon diff` does not compare them. */
  readonly foreignTables?: readonly CatalogForeignTableInfo[] | undefined;
  readonly views: readonly CatalogViewInfo[];
  readonly matviews: readonly CatalogMatviewInfo[];
  readonly columns: readonly CatalogColumnInfo[];
  readonly policies: readonly CatalogPolicyInfo[];
  readonly constraints: readonly CatalogConstraintInfo[];
  readonly indexes: readonly CatalogIndexInfo[];
  readonly triggers: readonly CatalogTriggerInfo[];
  /** Internal constraint triggers (`pg_trigger.tgisinternal AND tgconstraint <> 0`) for FK / deferrable constraints. */
  readonly constraintTriggers?: readonly CatalogConstraintTriggerInfo[] | undefined;
  /** Non-`_RETURN` rewrite rules on tables/partitions (`pg_catalog.pg_rewrite`). */
  readonly rules?: readonly CatalogRuleInfo[] | undefined;
  /** User-defined PostgreSQL enum types (`pg_type.typtype = 'e'`) and their ordered labels. */
  readonly enums?: readonly CatalogEnumInfo[] | undefined;
  /** Installed extensions (`pg_extension`) and their `deptype='e'` member inventories. */
  readonly extensions?: readonly CatalogExtensionInfo[] | undefined;
  readonly roles: readonly CatalogRoleInfo[];
  readonly runtimeMemberships: readonly CatalogRoleMembershipInfo[];
  readonly trackedMemberships?: readonly CatalogRoleMembershipInfo[] | undefined;
  readonly functions: readonly CatalogFunctionInfo[];
  readonly defaultAcls: readonly CatalogDefaultAclInfo[];
  readonly parameterAcls: readonly { readonly name: string; readonly acl: string }[];
  readonly databaseSettings?: Readonly<Record<string, string>> | undefined;
  /** Database-level `TEMPORARY` privileges for `PUBLIC` and tracked runtime roles. */
  readonly databaseTempPrivs?: CatalogDatabaseTempPrivs | undefined;
  readonly privileges: CatalogPrivilegeMatrix;
}

/**
 * Schema-qualified name, used in messages and as the key of every snapshot lookup map.
 * A part that contains a dot or a double quote is quoted, so `a."b.c"` and `"a.b".c` differ.
 */
export function qualifiedName(schema: string, name: string): string {
  return `${qualifiedNamePart(schema)}.${qualifiedNamePart(name)}`;
}

function qualifiedNamePart(part: string): string {
  return /[."]/.test(part) ? `"${part.replaceAll('"', '""')}"` : part;
}

/** SQL for the text `qualifiedName` builds, from two SQL expressions of type `name`. */
export function qualifiedNameSql(schema: string, name: string): string {
  const part = (expr: string): string =>
    `CASE WHEN ${expr} ~ '[."]' THEN '"' || pg_catalog.replace(${expr}::text, '"', '""') || '"' ELSE ${expr}::text END`;
  return `(${part(schema)} || '.' || ${part(name)})`;
}

/** Line breaks, terminal escapes, and invisible or direction-changing characters. */
const UNPRINTABLE = /[\p{Cc}\p{Cf}\u2028\u2029]/gu;

function codePointHex(ch: string, width: number): string {
  return (ch.codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(width, "0");
}

/**
 * Always double-quotes an identifier (safe for keywords like `position`). A name with
 * unprintable characters is written as a `U&"..."` identifier, so that a line break in it
 * cannot end a SQL comment that quotes the name.
 */
export function quoteIdent(ident: string): string {
  const quoted = ident.replaceAll('"', '""');
  if (ident.search(UNPRINTABLE) === -1) return `"${quoted}"`;
  const escaped = quoted.replaceAll("\\", "\\\\").replace(UNPRINTABLE, (ch) => {
    const hex = codePointHex(ch, 4);
    return hex.length > 4 ? `\\+${hex.padStart(6, "0")}` : `\\${hex}`;
  });
  return `U&"${escaped}"`;
}

/** Re-quotes the quoted names in a server-rendered type list (`oidvectortypes`, `format_type`). */
export function quoteTypeNames(types: string): string {
  return types.replace(/"((?:[^"]|"")*)"/g, (_all, name: string) =>
    quoteIdent(name.replaceAll('""', '"')),
  );
}

/** Makes catalog text safe to print on one terminal line: unprintable characters become `\u{...}`. */
export function displayText(text: string): string {
  return text.replace(UNPRINTABLE, (ch) => `\\u{${codePointHex(ch, 1)}}`);
}

const PG_TRUE = /^(?:t|tr|tru|true|y|ye|yes|on|1)$/i;

/** Whether a view's `reloptions` enable `security_invoker`, in any spelling PostgreSQL accepts. */
export function isSecurityInvokerView(reloptions: readonly string[]): boolean {
  return reloptions.some((option) => {
    const eq = option.indexOf("=");
    return (
      eq > 0 &&
      option.slice(0, eq).toLowerCase() === "security_invoker" &&
      PG_TRUE.test(option.slice(eq + 1).trim())
    );
  });
}

export function parsePgBool(raw: string | boolean): boolean {
  return raw === true || raw === "t" || raw === "true";
}

export function parsePgTextArray(raw: string | null): readonly string[] {
  if (raw === null || raw === "{}" || raw === "") {
    return [];
  }
  const inner = raw.startsWith("{") && raw.endsWith("}") ? raw.slice(1, -1) : raw;
  const result: string[] = [];
  let cur = "";
  let inQuotes = false;
  let escaping = false;
  for (let i = 0; i < inner.length; i += 1) {
    const ch = inner[i];
    if (ch === undefined) continue;
    if (escaping) {
      cur += ch;
      escaping = false;
    } else if (ch === "\\") {
      escaping = true;
    } else if (ch === '"') {
      inQuotes = !inQuotes;
    } else if (ch === "," && !inQuotes) {
      result.push(cur);
      cur = "";
    } else {
      cur += ch;
    }
  }
  result.push(cur);
  return result;
}

export function mapPgPolicyCmd(cmd: string): PolicyCommand {
  switch (cmd) {
    case "r":
      return "SELECT";
    case "a":
      return "INSERT";
    case "w":
      return "UPDATE";
    case "d":
      return "DELETE";
    default:
      return "ALL";
  }
}

/** Decodes `pg_trigger.tgtype` bit flags (see `pg_trigger.h`). */
export function decodeTriggerType(tgtype: number): {
  readonly timing: "BEFORE" | "AFTER" | "INSTEAD OF";
  readonly level: "ROW" | "STATEMENT";
  readonly events: readonly TriggerEvent[];
} {
  const events: TriggerEvent[] = [];
  if ((tgtype & 4) !== 0) events.push("INSERT");
  if ((tgtype & 16) !== 0) events.push("UPDATE");
  if ((tgtype & 8) !== 0) events.push("DELETE");
  if ((tgtype & 32) !== 0) events.push("TRUNCATE");
  const timing = (tgtype & 64) !== 0 ? "INSTEAD OF" : (tgtype & 2) !== 0 ? "BEFORE" : "AFTER";
  return { timing, level: (tgtype & 1) !== 0 ? "ROW" : "STATEMENT", events };
}

/**
 * Runtime fail-closed validator for verification modes (`"exact"` | `"compatible"`).
 * Uses `defaultMode` only when `mode === undefined`; rejects any other value so typos
 * or misconfigured JS callers never silently downgrade an exact gate.
 */
export function assertVerifyMode(mode: unknown, defaultMode?: VerifyMode): VerifyMode {
  if (mode === undefined && defaultMode !== undefined) {
    return defaultMode;
  }
  if (mode === "exact" || mode === "compatible") {
    return mode;
  }
  throw new PgCanonInvariantError(
    "PGCANON_INVALID_VERIFY_MODE",
    `Invalid verification mode ${JSON.stringify(mode)}; expected "exact" or "compatible"`,
  );
}

/**
 * Puts a report's diagnostics in one deterministic order, and keeps a suggestion that is only
 * a comment on one line: a deparsed definition or default can span lines, and only the first
 * would stay a comment.
 */
export function finishDiagnostics(diags: readonly VerifyDiagnostic[]): VerifyDiagnostic[] {
  const oneLine = diags.map((d) =>
    d.remediationSql.startsWith("--") && d.remediationSql.search(UNPRINTABLE) !== -1
      ? { ...d, remediationSql: displayText(d.remediationSql.replace(/\s+/g, " ")) }
      : d,
  );
  return oneLine.sort((a, b) => {
    if (a.severity !== b.severity) return a.severity === "error" ? -1 : 1;
    if (a.category !== b.category) return a.category < b.category ? -1 : 1;
    if (a.code !== b.code) return a.code < b.code ? -1 : 1;
    if (a.object !== b.object) return a.object < b.object ? -1 : 1;
    return a.message < b.message ? -1 : a.message > b.message ? 1 : 0;
  });
}
