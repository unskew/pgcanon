/**
 * Core invariant: Pure catalog snapshot data structures and deterministic
 * PostgreSQL wire-value parsers shared by `introspectCatalog`, `verifySchema`,
 * and `emitCatalogGuards`. Zero I/O or `pg` imports.
 */

import type { PolicyCommand } from "./types/graph-types.js";

export interface CatalogTableInfo {
  readonly schema: string;
  readonly name: string;
  readonly owner: string;
  readonly rlsEnabled: boolean;
  readonly rlsForced: boolean;
  readonly hasPublicGrants: boolean;
  readonly comment: string | null;
  readonly isPartitioned: boolean;
}

export interface CatalogPartitionInfo {
  readonly schema: string;
  readonly name: string;
  readonly parentName: string;
  readonly rlsEnabled: boolean;
  readonly rlsForced: boolean;
  readonly directAppGrants: readonly string[];
}

export interface CatalogViewInfo {
  readonly schema: string;
  readonly name: string;
  readonly owner: string;
  readonly reloptions: readonly string[];
}

export interface CatalogMatviewInfo {
  readonly schema: string;
  readonly name: string;
  readonly referencedTables: readonly string[];
}

export interface CatalogColumnInfo {
  readonly table: string;
  readonly name: string;
  readonly pgType: string;
  readonly notNull: boolean;
  readonly hasDefault: boolean;
  readonly generated: boolean;
}

export interface CatalogPolicyInfo {
  readonly table: string;
  readonly name: string;
  readonly permissive: boolean;
  readonly command: PolicyCommand;
  readonly roles: readonly string[];
  readonly qual: string | null;
  readonly withCheck: string | null;
}

export interface CatalogConstraintInfo {
  readonly table: string;
  readonly name: string;
  /** 'p' | 'f' | 'u' | 'c' | 'x' | 'n' (PG 18 NOT NULL) */
  readonly type: string;
  readonly validated: boolean;
  readonly enforced: boolean;
  readonly deferrable: boolean;
  readonly initDeferred: boolean;
  readonly deleteAction: string;
  readonly columns: readonly string[];
  readonly refTable: string | null;
  readonly refColumns: readonly string[];
  readonly definition: string;
}

export interface CatalogIndexInfo {
  readonly table: string;
  readonly name: string;
  readonly valid: boolean;
  readonly ready: boolean;
  readonly unique: boolean;
  readonly definition: string;
}

export interface CatalogTriggerInfo {
  readonly table: string;
  readonly name: string;
  readonly enabled: string;
  readonly deferrable: boolean;
  readonly initDeferred: boolean;
  readonly functionName: string;
}

export interface CatalogRoleInfo {
  readonly name: string;
  readonly login: boolean;
  readonly bypassRls: boolean;
  readonly superuser: boolean;
  readonly settings: Readonly<Record<string, string>>;
}

export interface CatalogFunctionInfo {
  readonly schema: string;
  readonly name: string;
  readonly identityArgs: string;
  readonly owner: string;
  readonly securityDefiner: boolean;
  readonly proconfig: readonly string[];
  readonly publicExecute: boolean;
  readonly executeByRole: Readonly<Record<string, boolean>>;
}

export interface CatalogPrivilegeMatrix {
  readonly schemaCreate: Readonly<Record<string, Readonly<Record<string, boolean>>>>;
  readonly tablePrivs: Readonly<
    Record<string, Readonly<Record<string, Readonly<Record<string, boolean>>>>>
  >;
  readonly columnUpdatePrivs: Readonly<Record<string, Readonly<Record<string, readonly string[]>>>>;
  readonly anyColumnPrivs: Readonly<
    Record<string, Readonly<Record<string, Readonly<Record<string, boolean>>>>>
  >;
}

export interface CatalogSnapshot {
  readonly tables: readonly CatalogTableInfo[];
  readonly partitions: readonly CatalogPartitionInfo[];
  readonly views: readonly CatalogViewInfo[];
  readonly matviews: readonly CatalogMatviewInfo[];
  readonly columns: readonly CatalogColumnInfo[];
  readonly policies: readonly CatalogPolicyInfo[];
  readonly constraints: readonly CatalogConstraintInfo[];
  readonly indexes: readonly CatalogIndexInfo[];
  readonly triggers: readonly CatalogTriggerInfo[];
  readonly roles: readonly CatalogRoleInfo[];
  readonly runtimeMemberships: readonly { readonly member: string; readonly granted: string }[];
  readonly functions: readonly CatalogFunctionInfo[];
  readonly defaultAcls: readonly {
    readonly role: string;
    readonly objType: string;
    readonly acl: string;
    readonly grantsPublicExecute: boolean;
  }[];
  readonly parameterAcls: readonly { readonly name: string; readonly acl: string }[];
  readonly privileges: CatalogPrivilegeMatrix;
}

export function parsePgBool(raw: string): boolean {
  return raw === "t" || raw === "true";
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
