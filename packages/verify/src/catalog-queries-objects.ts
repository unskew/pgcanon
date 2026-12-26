/**
 * Core invariant: Queries PostgreSQL structural catalog objects (tables via
 * `pg_class.relacl`, child partitions, views/matviews, columns, RLS policies,
 * constraints (incl. PG 18 `NOT ENFORCED` / `NOT NULL` rows), indexes, and triggers) across
 * EVERY non-system schema under the caller's `SET LOCAL search_path = pg_catalog`,
 * excluding extension-owned objects and temp relations.
 */

import type { PgConnection } from "@pgcanon/core";
import {
  lexSqlSegments,
  type PgServerCapabilities,
  quoteDoubleIdent,
} from "@pgcanon/core/internal";
import {
  type CatalogColumnInfo,
  type CatalogConstraintInfo,
  type CatalogConstraintTriggerInfo,
  type CatalogEnumInfo,
  type CatalogExtensionInfo,
  type CatalogForeignChildInfo,
  type CatalogForeignTableInfo,
  type CatalogGrantInfo,
  type CatalogIndexInfo,
  type CatalogMatviewInfo,
  type CatalogPartitionInfo,
  type CatalogPolicyInfo,
  type CatalogRuleInfo,
  type CatalogSchemaInfo,
  type CatalogTableInfo,
  type CatalogTriggerInfo,
  type CatalogViewInfo,
  decodeTriggerType,
  mapPgPolicyCmd,
  parsePgBool,
  parsePgTextArray,
  qualifiedNameSql,
} from "./catalog-types.js";

/**
 * Extracts the balanced `WHEN (<expr>)` predicate from PostgreSQL's own deparsed
 * `pg_get_triggerdef(t.oid)` output when `pg_trigger.tgqual IS NOT NULL`, avoiding
 * `pg_get_expr(t.tgqual, t.tgrelid)` (which fails with `bogus varno: 2` whenever a
 * trigger predicate references `NEW`). Ignores string literals, comments, and quoted
 * identifiers via `lexSqlSegments` and stops at top-level `EXECUTE` so trigger
 * arguments such as `'WHEN (false)'` are structurally excluded.
 */
function extractTriggerWhenClause(tgdef: string, hasWhenClause: boolean): string | null {
  if (!hasWhenClause) return null;
  let depth = 0;
  let offset = 0;
  let whenOpenIdx = -1;
  let whenCloseIdx = -1;
  let pendingWhen = false;
  let inWhen = false;

  for (const seg of lexSqlSegments(tgdef)) {
    if (seg.kind !== "code") {
      offset += seg.text.length;
      continue;
    }
    const text = seg.text;
    let i = 0;
    while (i < text.length) {
      const ch = text[i];
      if (ch === "(") {
        if (depth === 0 && pendingWhen) {
          whenOpenIdx = offset + i;
          whenCloseIdx = -1;
          pendingWhen = false;
          inWhen = true;
        }
        depth += 1;
        i += 1;
        continue;
      }
      if (ch === ")") {
        depth -= 1;
        if (depth === 0 && inWhen) {
          whenCloseIdx = offset + i;
          inWhen = false;
        }
        i += 1;
        continue;
      }
      if (depth === 0 && /[A-Za-z_]/.test(ch ?? "")) {
        const start = i;
        while (i < text.length && /[A-Za-z0-9_$]/.test(text[i] ?? "")) {
          i += 1;
        }
        const word = text.slice(start, i).toUpperCase();
        if (word === "EXECUTE" && whenCloseIdx !== -1) {
          return tgdef.slice(whenOpenIdx + 1, whenCloseIdx).trim();
        }
        pendingWhen = word === "WHEN";
        continue;
      }
      if (depth === 0 && !/\s/.test(ch ?? "")) {
        pendingWhen = false;
      }
      i += 1;
    }
    offset += text.length;
  }

  if (whenOpenIdx !== -1 && whenCloseIdx > whenOpenIdx) {
    return tgdef.slice(whenOpenIdx + 1, whenCloseIdx).trim();
  }
  return null;
}

export interface CatalogObjectsPart {
  readonly schemas: readonly string[];
  readonly schemaDetails: readonly CatalogSchemaInfo[];
  readonly tables: readonly CatalogTableInfo[];
  readonly partitions: readonly CatalogPartitionInfo[];
  readonly foreignInheritanceChildren: readonly CatalogForeignChildInfo[];
  readonly foreignTables: readonly CatalogForeignTableInfo[];
  readonly views: readonly CatalogViewInfo[];
  readonly matviews: readonly CatalogMatviewInfo[];
  readonly columns: readonly CatalogColumnInfo[];
  readonly policies: readonly CatalogPolicyInfo[];
  readonly constraints: readonly CatalogConstraintInfo[];
  readonly indexes: readonly CatalogIndexInfo[];
  readonly triggers: readonly CatalogTriggerInfo[];
  readonly constraintTriggers: readonly CatalogConstraintTriggerInfo[];
  readonly rules: readonly CatalogRuleInfo[];
  readonly enums: readonly CatalogEnumInfo[];
  readonly extensions: readonly CatalogExtensionInfo[];
}

/** SQL predicate over a `pg_namespace` alias selecting user (non-system) schemas. */
export function userSchemaPredicate(alias: string): string {
  return `(${alias}.nspname NOT IN ('pg_catalog', 'information_schema')
           AND ${alias}.nspname !~ '^pg_toast'
           AND ${alias}.nspname !~ '^pg_temp_')`;
}

function notExtensionMember(alias: string): string {
  return `NOT EXISTS (
          SELECT 1 FROM pg_catalog.pg_depend d
           WHERE d.classid = 'pg_catalog.pg_class'::regclass
             AND d.objid = ${alias}.oid
             AND d.deptype = 'e'
        )`;
}

function classHasPublicGrantsExpr(alias: string): string {
  return `(CASE
              WHEN pg_catalog.array_ndims(
                ${alias}.relacl
              ) = 1 THEN EXISTS (
                SELECT 1
                  FROM pg_catalog.aclexplode(
                    ${alias}.relacl
                  ) a
                 WHERE a.grantee = 0
              )
              ELSE false
            END)`;
}

function safeAclExpr(aclSql: string): string {
  return `(CASE WHEN pg_catalog.array_ndims(${aclSql}) = 1 THEN ${aclSql} ELSE NULL::aclitem[] END)`;
}

function classHasPublicColumnGrantsExpr(alias: string): string {
  return `EXISTS (
              SELECT 1
                FROM pg_catalog.pg_attribute pa
               WHERE pa.attrelid = ${alias}.oid
                 AND pa.attnum > 0
                 AND NOT pa.attisdropped
                 AND pa.attacl IS NOT NULL
                 AND EXISTS (
                   SELECT 1
                     FROM pg_catalog.aclexplode(${safeAclExpr("pa.attacl")}) ac
                    WHERE ac.grantee = 0
                 )
            )`;
}

/** Select-list expressions for the grantee, grantor, privilege, and grant-option flag of an `aclexplode` row. */
export function aclRowExprs(row: string): string {
  return `CASE WHEN ${row}.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(${row}.grantee)::text END,
                         pg_catalog.pg_get_userbyid(${row}.grantor)::text,
                         ${row}.privilege_type,
                         ${row}.is_grantable`;
}

/**
 * Effective ACL array for an object where SQL `NULL` means PostgreSQL's default ACL
 * (`acldefault`), an empty array `'{}'` means all privileges were revoked (empty),
 * and a 1-D array is returned verbatim.
 */
export function normalizedAclExpr(
  aclSql: string,
  objChar: "r" | "n" | "f",
  ownerSql: string,
): string {
  return `(CASE
    WHEN ${aclSql} IS NULL THEN pg_catalog.acldefault('${objChar}', ${ownerSql})
    WHEN pg_catalog.cardinality(${aclSql}) = 0 THEN ARRAY[]::aclitem[]
    WHEN pg_catalog.array_ndims(${aclSql}) = 1 THEN ${aclSql}
    ELSE NULL::aclitem[]
  END)`;
}

/** SQL subquery producing all normalized ACL rows (including owner) as JSON for `parseGrants`. */
export function objectExplicitAclExpr(
  aclSql: string,
  objChar: "r" | "n" | "f",
  ownerSql: string,
): string {
  return `(
              SELECT pg_catalog.json_agg(pg_catalog.json_build_array(${aclRowExprs("a")}))::text
                FROM pg_catalog.aclexplode(${normalizedAclExpr(aclSql, objChar, ownerSql)}) a
            )`;
}

/** Every normalized ACL row on a relation (incl. owner via `acldefault`) and its columns, for `parseGrants`. */
function classExplicitAclExpr(alias: string): string {
  return `(
              SELECT pg_catalog.json_agg(pg_catalog.json_build_array(g.grantee, g.grantor, g.privilege, g.is_grantable, g.col))::text
                FROM (
                  SELECT ${aclRowExprs("a")}, NULL::text
                    FROM pg_catalog.aclexplode(${normalizedAclExpr(`${alias}.relacl`, "r", `${alias}.relowner`)}) a
                  UNION ALL
                  SELECT ${aclRowExprs("ac")}, pa.attname::text
                    FROM pg_catalog.pg_attribute pa
                    CROSS JOIN LATERAL pg_catalog.aclexplode(${safeAclExpr("pa.attacl")}) ac
                   WHERE pa.attrelid = ${alias}.oid
                     AND pa.attnum > 0
                     AND NOT pa.attisdropped
                     AND pa.attacl IS NOT NULL
                ) g (grantee, grantor, privilege, is_grantable, col)
            )`;
}

/** Parses a JSON array of `[grantee, grantor, privilege, isGrantable, column?]` (or legacy `[grantee, grantor, privilege, column?]`) rows. */
export function parseGrants(raw: string | null): readonly CatalogGrantInfo[] {
  if (raw === null) return [];
  const rows = JSON.parse(raw) as readonly [
    string,
    string,
    string,
    (boolean | string | null)?,
    (string | null)?,
  ][];
  return rows.map(([grantee, grantor, privilege, fourth, fifth]) => {
    const isGrantable = typeof fourth === "boolean" ? fourth : undefined;
    const column = typeof fourth === "boolean" ? fifth : fourth;
    return {
      grantee,
      grantor,
      privilege,
      ...(isGrantable !== undefined ? { isGrantable } : {}),
      ...(typeof column === "string" ? { column } : {}),
    };
  });
}

export function granteesOf(grants: readonly CatalogGrantInfo[]): readonly string[] {
  return [...new Set(grants.map((g) => g.grantee))].sort();
}

/** An empty map keyed by role name; without a prototype, no name can reach `Object.prototype`. */
export function emptyRoleMap<T>(): Record<string, T> {
  return Object.create(null) as Record<string, T>;
}

function roleFlagMap(
  roles: readonly string[],
  rawGranted: string | null,
): Readonly<Record<string, boolean>> {
  const granted = new Set(parsePgTextArray(rawGranted));
  const out = emptyRoleMap<boolean>();
  for (const role of roles) {
    out[role] = granted.has(role);
  }
  return out;
}

function parseJsonStringMap(raw: string | null): Readonly<Record<string, string>> {
  if (raw === null || raw === "") {
    return {};
  }
  const parsed = JSON.parse(raw) as Record<string, unknown>;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(parsed)) {
    if (typeof v === "string") {
      out[k] = v;
    }
  }
  return out;
}

function mapColumnStorage(raw: string | null | undefined): "p" | "e" | "x" | "m" | undefined {
  if (raw === "p" || raw === "e" || raw === "x" || raw === "m") return raw;
  return undefined;
}

function mapColumnCompression(raw: string | null | undefined): "" | "p" | "l" | undefined {
  if (raw === "p" || raw === "l") return raw;
  if (raw === "" || raw === "\0") return "";
  return undefined;
}

function mapGeneratedKind(raw: string): "" | "s" | "v" {
  return raw === "s" || raw === "v" ? raw : "";
}

function mapIdentityKind(raw: string): "" | "a" | "d" {
  return raw === "a" || raw === "d" ? raw : "";
}

function grantInfo(
  raw: string | null,
  owner: string,
): {
  readonly nonOwnerGrantees: readonly string[];
  readonly grants: readonly CatalogGrantInfo[];
  readonly explicitAcl: readonly CatalogGrantInfo[];
} {
  const explicitAcl = parseGrants(raw);
  const grants = explicitAcl.filter((g) => g.grantee !== owner);
  return { nonOwnerGrantees: granteesOf(grants), grants, explicitAcl };
}

export async function introspectSchemaObjects(
  conn: PgConnection,
  runtimeRoles: readonly string[],
  trackedRoles: readonly string[],
  caps: PgServerCapabilities,
): Promise<CatalogObjectsPart> {
  const userNs = userSchemaPredicate("n");

  const schemasRes = await conn.query<{
    readonly nspname: string;
    readonly owner: string;
    readonly has_public_usage: string;
    readonly has_public_create: string;
    readonly usage_roles: string | null;
    readonly explicit_acl: string | null;
  }>(
    `SELECT n.nspname,
            r.rolname AS owner,
            pg_catalog.has_schema_privilege('public', n.oid, 'USAGE')::text AS has_public_usage,
            pg_catalog.has_schema_privilege('public', n.oid, 'CREATE')::text AS has_public_create,
            (
              SELECT pg_catalog.array_agg(rr ORDER BY rr)::text
                FROM unnest($1::text[]) AS rr
               WHERE pg_catalog.has_schema_privilege(rr, n.oid, 'USAGE')
            ) AS usage_roles,
            ${objectExplicitAclExpr("n.nspacl", "n", "n.nspowner")} AS explicit_acl
       FROM pg_catalog.pg_namespace n
       JOIN pg_catalog.pg_roles r ON r.oid = n.nspowner
      WHERE ${userNs}
        AND NOT EXISTS (
          SELECT 1 FROM pg_catalog.pg_depend d
           WHERE d.classid = 'pg_catalog.pg_namespace'::regclass
             AND d.objid = n.oid
             AND d.deptype = 'e'
        )
      ORDER BY n.nspname`,
    [trackedRoles],
  );

  // 1. User tables in every non-system schema (excluding extensions, temp tables, child partitions)
  const tablesRes = await conn.query<{
    readonly nspname: string;
    readonly relname: string;
    readonly owner: string;
    readonly rls: string;
    readonly force_rls: string;
    readonly has_public_grants: string;
    readonly has_public_col_grants: string;
    readonly comment: string | null;
    readonly relkind: string;
    readonly partition_key: string | null;
    readonly persistence: string;
    readonly replica_identity: string;
    readonly inherits: string | null;
    readonly explicit_acl: string | null;
    readonly reloptions: string | null;
    readonly relnatts: string;
  }>(
    `SELECT n.nspname,
            c.relname,
            r.rolname AS owner,
            c.relrowsecurity::text AS rls,
            c.relforcerowsecurity::text AS force_rls,
            ${classHasPublicGrantsExpr("c")}::text AS has_public_grants,
            ${classHasPublicColumnGrantsExpr("c")}::text AS has_public_col_grants,
            pg_catalog.obj_description(c.oid, 'pg_class') AS comment,
            c.relkind::text AS relkind,
            CASE WHEN c.relkind = 'p' THEN pg_catalog.pg_get_partkeydef(c.oid) ELSE NULL END AS partition_key,
            c.relpersistence::text AS persistence,
            c.relreplident::text AS replica_identity,
            (
              SELECT pg_catalog.array_agg(
                pg_catalog.quote_ident(pn.nspname) || '.' || pg_catalog.quote_ident(p.relname)
                ORDER BY i.inhseqno
              )::text
                FROM pg_catalog.pg_inherits i
                JOIN pg_catalog.pg_class p ON p.oid = i.inhparent
                JOIN pg_catalog.pg_namespace pn ON pn.oid = p.relnamespace
               WHERE i.inhrelid = c.oid
            ) AS inherits,
            ${classExplicitAclExpr("c")} AS explicit_acl,
            c.reloptions::text AS reloptions,
            c.relnatts::text AS relnatts
       FROM pg_catalog.pg_class c
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
       JOIN pg_catalog.pg_roles r ON r.oid = c.relowner
      WHERE ${userNs}
        AND c.relkind IN ('r', 'p')
        AND c.relpersistence <> 't'
        AND NOT c.relispartition
        AND (
          ${notExtensionMember("c")}
          OR EXISTS (SELECT 1 FROM pg_catalog.pg_inherits inh WHERE inh.inhrelid = c.oid)
        )
      ORDER BY n.nspname, c.relname`,
  );

  // 2. Child table partitions (relkind IN ('r','p') excludes attached partition indexes;
  //    captures relkind + pg_get_partkeydef so sub-partitioned children cannot drift silently)
  const partitionsRes = await conn.query<{
    readonly nspname: string;
    readonly relname: string;
    readonly owner: string;
    readonly parent_schema: string;
    readonly parent_name: string;
    readonly rls: string;
    readonly force_rls: string;
    readonly direct_grants: string | null;
    readonly explicit_acl: string | null;
    readonly has_public_grants: string;
    readonly has_public_col_grants: string;
    readonly partition_bound: string | null;
    readonly relkind: string;
    readonly partition_key: string | null;
    readonly partition_strategy: string | null;
    readonly has_partition_expressions: string;
    readonly detach_pending: string;
    readonly persistence: string;
    readonly replica_identity: string;
    readonly reloptions: string | null;
    readonly relnatts: string;
  }>(
    `SELECT n.nspname,
            c.relname,
            r.rolname AS owner,
            pn.nspname AS parent_schema,
            p.relname AS parent_name,
            c.relrowsecurity::text AS rls,
            c.relforcerowsecurity::text AS force_rls,
            (
              SELECT pg_catalog.array_agg(rr ORDER BY rr)::text
                FROM unnest($1::text[]) AS rr
               WHERE pg_catalog.has_table_privilege(
                       rr, c.oid, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER${caps.maintainPrivilege ? ",MAINTAIN" : ""}'
                     )
                  OR pg_catalog.has_any_column_privilege(
                       rr, c.oid, 'SELECT,INSERT,UPDATE,REFERENCES'
                     )
            ) AS direct_grants,
            ${classExplicitAclExpr("c")} AS explicit_acl,
            ${classHasPublicGrantsExpr("c")}::text AS has_public_grants,
            ${classHasPublicColumnGrantsExpr("c")}::text AS has_public_col_grants,
            pg_catalog.pg_get_expr(c.relpartbound, c.oid) AS partition_bound,
            c.relkind::text AS relkind,
            CASE WHEN c.relkind = 'p' THEN pg_catalog.pg_get_partkeydef(c.oid) ELSE NULL END AS partition_key,
            pt.partstrat::text AS partition_strategy,
            (pt.partexprs IS NOT NULL)::text AS has_partition_expressions,
            i.inhdetachpending::text AS detach_pending,
            c.relpersistence::text AS persistence,
            c.relreplident::text AS replica_identity,
            c.reloptions::text AS reloptions,
            c.relnatts::text AS relnatts
       FROM pg_catalog.pg_class c
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
       JOIN pg_catalog.pg_roles r ON r.oid = c.relowner
       JOIN pg_catalog.pg_inherits i ON i.inhrelid = c.oid
       JOIN pg_catalog.pg_class p ON p.oid = i.inhparent
       JOIN pg_catalog.pg_namespace pn ON pn.oid = p.relnamespace
       LEFT JOIN pg_catalog.pg_partitioned_table pt ON pt.partrelid = c.oid
      WHERE (${userNs} OR ${userSchemaPredicate("pn")})
        AND c.relkind IN ('r', 'p', 'f')
        AND c.relispartition
        AND c.relpersistence <> 't'
      ORDER BY n.nspname, c.relname`,
    [runtimeRoles],
  );

  // 3. Views and materialized views
  const viewsRes = await conn.query<{
    readonly nspname: string;
    readonly relname: string;
    readonly owner: string;
    readonly reloptions: string | null;
    readonly definition: string;
    readonly has_public_grants: string;
    readonly select_roles: string | null;
    readonly write_roles: string | null;
    readonly column_defaults: string | null;
    readonly explicit_acl: string | null;
    readonly reads: string | null;
  }>(
    `SELECT n.nspname,
            c.relname,
            r.rolname AS owner,
            c.reloptions::text AS reloptions,
            pg_catalog.pg_get_viewdef(c.oid, true) AS definition,
            (${classHasPublicGrantsExpr("c")} OR ${classHasPublicColumnGrantsExpr("c")})::text AS has_public_grants,
            ${classExplicitAclExpr("c")} AS explicit_acl,
            (
              SELECT pg_catalog.array_agg(rr ORDER BY rr)::text
                FROM unnest($1::text[]) AS rr
               WHERE pg_catalog.has_table_privilege(rr, c.oid, 'SELECT')
                  OR pg_catalog.has_any_column_privilege(rr, c.oid, 'SELECT')
            ) AS select_roles,
            (
              SELECT pg_catalog.array_agg(rr ORDER BY rr)::text
                FROM unnest($1::text[]) AS rr
               WHERE pg_catalog.has_table_privilege(rr, c.oid, 'INSERT,UPDATE,DELETE')
                  OR pg_catalog.has_any_column_privilege(rr, c.oid, 'INSERT,UPDATE')
            ) AS write_roles,
            (
              SELECT pg_catalog.jsonb_object_agg(
                       a.attname,
                       pg_catalog.pg_get_expr(ad.adbin, ad.adrelid)
                       ORDER BY a.attnum
                     )::text
                FROM pg_catalog.pg_attribute a
                JOIN pg_catalog.pg_attrdef ad
                  ON ad.adrelid = a.attrelid AND ad.adnum = a.attnum
               WHERE a.attrelid = c.oid
                 AND a.attnum > 0
                 AND NOT a.attisdropped
                 AND a.atthasdef
            ) AS column_defaults,
            (
              SELECT pg_catalog.jsonb_agg(DISTINCT pg_catalog.jsonb_build_array(refn.nspname, refc.relname))::text
                FROM pg_catalog.pg_rewrite rw
                JOIN pg_catalog.pg_depend dep
                  ON dep.classid = 'pg_catalog.pg_rewrite'::regclass
                 AND dep.objid = rw.oid
                 AND dep.refclassid = 'pg_catalog.pg_class'::regclass
                 AND dep.refobjid <> c.oid
                JOIN pg_catalog.pg_class refc ON refc.oid = dep.refobjid
                JOIN pg_catalog.pg_namespace refn ON refn.oid = refc.relnamespace
               WHERE rw.ev_class = c.oid
                 AND rw.rulename = '_RETURN'
            ) AS reads
       FROM pg_catalog.pg_class c
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
       JOIN pg_catalog.pg_roles r ON r.oid = c.relowner
      WHERE ${userNs}
        AND c.relkind = 'v'
        AND c.relpersistence <> 't'
        AND ${notExtensionMember("c")}
      ORDER BY n.nspname, c.relname`,
    [runtimeRoles],
  );

  // Matviews: resolve base tables transitively through views / nested matviews (Fable L8).
  const matviewsRes = await conn.query<{
    readonly nspname: string;
    readonly relname: string;
    readonly owner: string;
    readonly definition: string;
    readonly has_public_grants: string;
    readonly select_roles: string | null;
    readonly relispopulated: string;
    readonly reloptions: string | null;
    readonly explicit_acl: string | null;
    readonly ref_tables: string | null;
  }>(
    `WITH RECURSIVE deps(root, relid) AS (
       SELECT mv.oid, mv.oid
         FROM pg_catalog.pg_class mv
        WHERE mv.relkind = 'm'
       UNION
       SELECT d.root, dep.refobjid
         FROM deps d
         JOIN pg_catalog.pg_class cur ON cur.oid = d.relid
         JOIN pg_catalog.pg_rewrite rw ON rw.ev_class = cur.oid
         JOIN pg_catalog.pg_depend dep
           ON dep.classid = 'pg_catalog.pg_rewrite'::regclass
          AND dep.objid = rw.oid
          AND dep.refclassid = 'pg_catalog.pg_class'::regclass
          AND dep.refobjid <> cur.oid
        WHERE cur.relkind IN ('m', 'v')
     )
     SELECT n.nspname,
            mv.relname,
            r.rolname AS owner,
            pg_catalog.pg_get_viewdef(mv.oid, true) AS definition,
            (${classHasPublicGrantsExpr("mv")} OR ${classHasPublicColumnGrantsExpr("mv")})::text AS has_public_grants,
            (
              SELECT pg_catalog.array_agg(rr ORDER BY rr)::text
                FROM unnest($1::text[]) AS rr
               WHERE pg_catalog.has_table_privilege(rr, mv.oid, 'SELECT')
                  OR pg_catalog.has_any_column_privilege(rr, mv.oid, 'SELECT')
            ) AS select_roles,
            mv.relispopulated::text AS relispopulated,
            mv.reloptions::text AS reloptions,
            ${classExplicitAclExpr("mv")} AS explicit_acl,
            (
              SELECT pg_catalog.array_agg(DISTINCT ${qualifiedNameSql("refn.nspname", "refc.relname")})::text
                FROM deps d
                JOIN pg_catalog.pg_class refc ON refc.oid = d.relid
                JOIN pg_catalog.pg_namespace refn ON refn.oid = refc.relnamespace
               WHERE d.root = mv.oid
                 AND refc.relkind IN ('r', 'p')
            ) AS ref_tables
       FROM pg_catalog.pg_class mv
       JOIN pg_catalog.pg_namespace n ON n.oid = mv.relnamespace
       JOIN pg_catalog.pg_roles r ON r.oid = mv.relowner
      WHERE ${userNs}
        AND mv.relkind = 'm'
        AND ${notExtensionMember("mv")}
      ORDER BY n.nspname, mv.relname`,
    [runtimeRoles],
  );

  // 4. Columns (including materialized views for index boundedness, TOAST storage/compression,
  //    direct pg_type metadata, domain chains, and owned identity sequence metadata)
  const colsRes = await conn.query<{
    readonly nspname: string;
    readonly tablename: string;
    readonly relkind: string;
    readonly attname: string;
    readonly pg_type: string;
    readonly attnotnull: string;
    readonly atthasdef: string;
    readonly attgenerated: string;
    readonly attidentity: string;
    readonly attstorage: string;
    readonly attcompression: string;
    readonly type_kind: string;
    readonly type_len: string;
    readonly type_align: string;
    readonly type_schema: string;
    readonly type_name: string;
    readonly type_mod: string;
    readonly default_expr: string | null;
    readonly collation_name: string | null;
    readonly is_domain: string | null;
    readonly is_direct_domain: string | null;
    readonly domain_has_default: string | null;
    readonly domain_has_constraints: string | null;
    readonly seq_type: string | null;
    readonly seq_start: string | null;
    readonly seq_increment: string | null;
    readonly seq_min: string | null;
    readonly seq_max: string | null;
    readonly seq_cache: string | null;
    readonly seq_cycle: string | null;
    readonly seq_persistence: string | null;
    readonly seq_schema: string | null;
    readonly seq_name: string | null;
    readonly seq_readable: string | null;
  }>(
    `SELECT n.nspname,
            c.relname AS tablename,
            c.relkind::text AS relkind,
            a.attname,
            pg_catalog.format_type(a.atttypid, a.atttypmod) AS pg_type,
            a.attnotnull::text AS attnotnull,
            a.atthasdef::text AS atthasdef,
            a.attgenerated::text AS attgenerated,
            a.attidentity::text AS attidentity,
            a.attstorage::text AS attstorage,
            a.attcompression::text AS attcompression,
            at.typtype::text AS type_kind,
            at.typlen::int4::text AS type_len,
            at.typalign::text AS type_align,
            tn.nspname AS type_schema,
            at.typname AS type_name,
            a.atttypmod::int4::text AS type_mod,
            pg_catalog.pg_get_expr(ad.adbin, ad.adrelid) AS default_expr,
            CASE
              WHEN a.attcollation = 0 THEN NULL
              ELSE pg_catalog.quote_ident(cn.nspname) || '.' || pg_catalog.quote_ident(coll.collname)
            END AS collation_name,
            dom.is_domain,
            dom.is_direct_domain,
            dom.domain_has_default,
            dom.domain_has_constraints,
            idseq.seq_type,
            idseq.seq_start,
            idseq.seq_increment,
            idseq.seq_min,
            idseq.seq_max,
            idseq.seq_cache,
            idseq.seq_cycle,
            idseq.seq_persistence,
            idseq.seq_schema,
            idseq.seq_name,
            idseq.seq_readable
       FROM pg_catalog.pg_attribute a
       JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
       JOIN pg_catalog.pg_type at ON at.oid = a.atttypid
       JOIN pg_catalog.pg_namespace tn ON tn.oid = at.typnamespace
       LEFT JOIN pg_catalog.pg_attrdef ad ON ad.adrelid = a.attrelid AND ad.adnum = a.attnum
       LEFT JOIN pg_catalog.pg_collation coll ON coll.oid = a.attcollation AND a.attcollation <> 0
       LEFT JOIN pg_catalog.pg_namespace cn ON cn.oid = coll.collnamespace
       LEFT JOIN LATERAL (
         WITH RECURSIVE dom_chain(typid, depth, is_elem) AS (
           SELECT a.atttypid, 0, false
           UNION ALL
           SELECT CASE
                    WHEN t.typtype = 'd' THEN t.typbasetype
                    WHEN t.typelem <> 0
                     AND t.typsubscript = 'pg_catalog.array_subscript_handler'::regproc
                      THEN t.typelem
                    ELSE 0::oid
                  END,
                  dc.depth + 1,
                  dc.is_elem OR (t.typtype <> 'd' AND t.typelem <> 0)
             FROM dom_chain dc
             JOIN pg_catalog.pg_type t ON t.oid = dc.typid
            WHERE dc.depth < 32
              AND (
                t.typtype = 'd'
                OR (
                  t.typelem <> 0
                  AND t.typsubscript = 'pg_catalog.array_subscript_handler'::regproc
                )
              )
         )
         SELECT COALESCE(bool_or(t.typtype = 'd'), false)::text AS is_domain,
                COALESCE(bool_or(t.typtype = 'd' AND NOT dc.is_elem), false)::text AS is_direct_domain,
                COALESCE(bool_or(t.typtype = 'd' AND t.typdefault IS NOT NULL), false)::text AS domain_has_default,
                COALESCE(
                  bool_or(
                    t.typtype = 'd'
                    AND (
                      t.typnotnull
                      OR EXISTS (
                        SELECT 1
                          FROM pg_catalog.pg_constraint dc_con
                         WHERE dc_con.contypid = t.oid
                      )
                    )
                  ),
                  false
                )::text AS domain_has_constraints
           FROM dom_chain dc
           JOIN pg_catalog.pg_type t ON t.oid = dc.typid
       ) dom ON true
       LEFT JOIN LATERAL (
         SELECT pg_catalog.format_type(seq.seqtypid, NULL) AS seq_type,
                seq.seqstart::text AS seq_start,
                seq.seqincrement::text AS seq_increment,
                seq.seqmin::text AS seq_min,
                seq.seqmax::text AS seq_max,
                seq.seqcache::text AS seq_cache,
                seq.seqcycle::text AS seq_cycle,
                sc.relpersistence::text AS seq_persistence,
                sn.nspname AS seq_schema,
                sc.relname AS seq_name,
                (
                  pg_catalog.has_schema_privilege(sn.oid, 'USAGE')
                  AND pg_catalog.has_sequence_privilege(seq.seqrelid, 'SELECT')
                )::text AS seq_readable
           FROM pg_catalog.pg_depend dep
           JOIN pg_catalog.pg_sequence seq ON seq.seqrelid = dep.objid
           JOIN pg_catalog.pg_class sc ON sc.oid = seq.seqrelid
           JOIN pg_catalog.pg_namespace sn ON sn.oid = sc.relnamespace
           LEFT JOIN pg_catalog.pg_attribute ra
             ON ra.attrelid = pg_catalog.pg_partition_root(a.attrelid)
            AND ra.attname = a.attname
            AND NOT ra.attisdropped
          WHERE dep.classid = 'pg_catalog.pg_class'::regclass
            AND dep.refclassid = 'pg_catalog.pg_class'::regclass
            AND dep.deptype = 'i'
            AND (
              (dep.refobjid = a.attrelid AND dep.refobjsubid = a.attnum)
              OR (
                ra.attrelid IS NOT NULL
                AND dep.refobjid = ra.attrelid
                AND dep.refobjsubid = ra.attnum
              )
            )
          ORDER BY CASE WHEN dep.refobjid = a.attrelid THEN 0 ELSE 1 END
          LIMIT 1
       ) idseq ON a.attidentity IN ('a', 'd')
      WHERE ${userNs}
        AND c.relkind IN ('r', 'p', 'm')
        AND c.relpersistence <> 't'
        AND a.attnum > 0
        AND NOT a.attisdropped
      ORDER BY n.nspname, c.relname, a.attnum`,
  );

  // 4b. Read live (last_value, is_called) directly from readable permanent owned
  //     identity sequences so compatible-mode capacity checks catch BOTH row-consumed
  //     sequences AND `ALTER COLUMN ... RESTART WITH N` (where `pg_sequence_last_value`
  //     returns NULL while `is_called = false`).
  const seqTargets: { readonly key: string; readonly schema: string; readonly name: string }[] = [];
  const seenSeqKeys = new Set<string>();
  for (const c of colsRes.rows) {
    if (
      c.seq_schema !== null &&
      c.seq_name !== null &&
      c.seq_persistence === "p" &&
      parsePgBool(c.seq_readable ?? false)
    ) {
      const k = `${c.seq_schema}\0${c.seq_name}`;
      if (!seenSeqKeys.has(k)) {
        seenSeqKeys.add(k);
        seqTargets.push({ key: k, schema: c.seq_schema, name: c.seq_name });
      }
    }
  }
  const seqStateByKey = new Map<
    string,
    { readonly lastValue: string; readonly isCalled: boolean }
  >();
  const SEQ_BATCH_SIZE = 100;
  for (let offset = 0; offset < seqTargets.length; offset += SEQ_BATCH_SIZE) {
    const batch = seqTargets.slice(offset, offset + SEQ_BATCH_SIZE);
    const unionSql = batch
      .map(
        (t, idx) =>
          `SELECT ${idx}::int4 AS idx, last_value::text AS last_value, is_called::text AS is_called FROM ${quoteDoubleIdent(t.schema)}.${quoteDoubleIdent(t.name)}`,
      )
      .join("\nUNION ALL\n");
    const seqStateRes = await conn.query<{
      readonly idx: string;
      readonly last_value: string;
      readonly is_called: string;
    }>(unionSql);
    for (const row of seqStateRes.rows) {
      const target = batch[Number.parseInt(row.idx, 10)];
      if (target !== undefined) {
        seqStateByKey.set(target.key, {
          lastValue: row.last_value,
          isCalled: parsePgBool(row.is_called),
        });
      }
    }
  }

  // 5. Complete RLS policies (deparsed via pg_get_expr)
  const policiesRes = await conn.query<{
    readonly nspname: string;
    readonly tablename: string;
    readonly polname: string;
    readonly polpermissive: string;
    readonly polcmd: string;
    readonly roles: string;
    readonly qual: string | null;
    readonly with_check: string | null;
    readonly referenced_functions: string | null;
  }>(
    `SELECT n.nspname,
            c.relname AS tablename,
            p.polname,
            p.polpermissive::text AS polpermissive,
            p.polcmd::text AS polcmd,
            (
              SELECT pg_catalog.array_agg(
                CASE WHEN r_oid = 0 THEN 'public' ELSE r.rolname END
                ORDER BY CASE WHEN r_oid = 0 THEN 'public' ELSE r.rolname END
              )::text
                FROM unnest(p.polroles) AS r_oid
                LEFT JOIN pg_catalog.pg_roles r ON r.oid = r_oid
            ) AS roles,
            pg_catalog.pg_get_expr(p.polqual, p.polrelid) AS qual,
            pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid) AS with_check,
            (
              SELECT pg_catalog.array_agg(
                DISTINCT ${qualifiedNameSql("fn.nspname", "pr.proname")}
                ORDER BY ${qualifiedNameSql("fn.nspname", "pr.proname")}
              )::text
                FROM pg_catalog.pg_depend dep
                JOIN pg_catalog.pg_proc pr ON pr.oid = dep.refobjid
                JOIN pg_catalog.pg_namespace fn ON fn.oid = pr.pronamespace
               WHERE dep.classid = 'pg_catalog.pg_policy'::regclass
                 AND dep.objid = p.oid
                 AND dep.refclassid = 'pg_catalog.pg_proc'::regclass
            ) AS referenced_functions
       FROM pg_catalog.pg_policy p
       JOIN pg_catalog.pg_class c ON c.oid = p.polrelid
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      WHERE ${userNs}
        AND c.relpersistence <> 't'
      ORDER BY n.nspname, c.relname, p.polname`,
  );

  // 6. Constraints (enforcement, PG 18 `contype = 'n'` rows, and conparentid lineage included)
  const constraintsRes = await conn.query<{
    readonly nspname: string;
    readonly tablename: string;
    readonly conname: string;
    readonly contype: string;
    readonly convalidated: string;
    readonly conenforced: string;
    readonly condeferrable: string;
    readonly condeferred: string;
    readonly confdeltype: string;
    readonly confupdtype: string;
    readonly del_set_cols: string | null;
    readonly cols: string | null;
    readonly ref_schema: string | null;
    readonly ref_table: string | null;
    readonly ref_cols: string | null;
    readonly condef: string;
    readonly conislocal: string;
    readonly parent_schema: string | null;
    readonly parent_table: string | null;
    readonly parent_name: string | null;
  }>(
    `SELECT n.nspname,
            c.relname AS tablename,
            con.conname,
            con.contype::text AS contype,
            con.convalidated::text AS convalidated,
            ${caps.constraintEnforcement ? "con.conenforced::text" : "'true'"} AS conenforced,
            con.condeferrable::text AS condeferrable,
            con.condeferred::text AS condeferred,
            con.confdeltype::text AS confdeltype,
            con.confupdtype::text AS confupdtype,
            (
              SELECT pg_catalog.array_agg(a.attname ORDER BY ord)::text
                FROM unnest(con.confdelsetcols) WITH ORDINALITY AS k(attnum, ord)
                JOIN pg_catalog.pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = k.attnum
            ) AS del_set_cols,
            (
              SELECT pg_catalog.array_agg(a.attname ORDER BY ord)::text
                FROM unnest(con.conkey) WITH ORDINALITY AS k(attnum, ord)
                JOIN pg_catalog.pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = k.attnum
            ) AS cols,
            rn.nspname AS ref_schema,
            rc.relname AS ref_table,
            (
              SELECT pg_catalog.array_agg(a.attname ORDER BY ord)::text
                FROM unnest(con.confkey) WITH ORDINALITY AS k(attnum, ord)
                JOIN pg_catalog.pg_attribute a ON a.attrelid = con.confrelid AND a.attnum = k.attnum
            ) AS ref_cols,
            pg_catalog.pg_get_constraintdef(con.oid) AS condef,
            con.conislocal::text AS conislocal,
            pn.nspname AS parent_schema,
            pc.relname AS parent_table,
            pcon.conname AS parent_name
       FROM pg_catalog.pg_constraint con
       JOIN pg_catalog.pg_class c ON c.oid = con.conrelid
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
       LEFT JOIN pg_catalog.pg_class rc ON rc.oid = con.confrelid
       LEFT JOIN pg_catalog.pg_namespace rn ON rn.oid = rc.relnamespace
       LEFT JOIN pg_catalog.pg_constraint pcon ON pcon.oid = con.conparentid AND con.conparentid <> 0
       LEFT JOIN pg_catalog.pg_class pc ON pc.oid = pcon.conrelid
       LEFT JOIN pg_catalog.pg_namespace pn ON pn.oid = pc.relnamespace
      WHERE ${userNs}
        AND c.relkind IN ('r', 'p')
        AND c.relpersistence <> 't'
      ORDER BY n.nspname, c.relname, con.conname`,
  );

  // 7. Indexes (indisvalid, indisready, indisreplident, key & INCLUDE columns, access method, predicate, expressions, inheritance)
  const indexesRes = await conn.query<{
    readonly nspname: string;
    readonly tablename: string;
    readonly indexname: string;
    readonly indisvalid: string;
    readonly indisready: string;
    readonly indisunique: string;
    readonly indisreplident: string;
    readonly indisclustered: string;
    readonly amname: string;
    readonly key_cols: string | null;
    readonly include_cols: string | null;
    readonly predicate: string | null;
    readonly indexdef: string;
    readonly backs_constraint: string;
    readonly has_expressions: string;
    readonly is_partition_inherited: string;
    readonly hash_ops_supported: string | null;
  }>(
    `SELECT n.nspname,
            tc.relname AS tablename,
            ic.relname AS indexname,
            i.indisvalid::text AS indisvalid,
            i.indisready::text AS indisready,
            i.indisunique::text AS indisunique,
            i.indisreplident::text AS indisreplident,
            i.indisclustered::text AS indisclustered,
            am.amname,
            (
              SELECT pg_catalog.array_agg(COALESCE(a.attname, '') ORDER BY k.ord)::text
                FROM unnest(i.indkey::int2[]) WITH ORDINALITY AS k(attnum, ord)
                LEFT JOIN pg_catalog.pg_attribute a
                  ON a.attrelid = i.indrelid AND a.attnum = k.attnum AND k.attnum > 0
               WHERE k.ord <= i.indnkeyatts
            ) AS key_cols,
            (
              SELECT pg_catalog.array_agg(COALESCE(a.attname, '') ORDER BY k.ord)::text
                FROM unnest(i.indkey::int2[]) WITH ORDINALITY AS k(attnum, ord)
                LEFT JOIN pg_catalog.pg_attribute a
                  ON a.attrelid = i.indrelid AND a.attnum = k.attnum AND k.attnum > 0
               WHERE k.ord > i.indnkeyatts
            ) AS include_cols,
            pg_catalog.pg_get_expr(i.indpred, i.indrelid) AS predicate,
            pg_catalog.pg_get_indexdef(i.indexrelid) AS indexdef,
            EXISTS (
              SELECT 1
                FROM pg_catalog.pg_depend d
               WHERE d.classid = 'pg_catalog.pg_class'::regclass
                 AND d.objid = i.indexrelid
                 AND d.refclassid = 'pg_catalog.pg_constraint'::regclass
                 AND d.deptype = 'i'
            )::text AS backs_constraint,
            (i.indexprs IS NOT NULL)::text AS has_expressions,
            EXISTS (
              SELECT 1
                FROM pg_catalog.pg_inherits pi
               WHERE pi.inhrelid = i.indexrelid
            )::text AS is_partition_inherited,
            CASE
              WHEN am.amname <> 'hash' THEN NULL
              ELSE (
                SELECT COALESCE(pg_catalog.bool_and(
                  CASE
                    WHEN k.attnum <= 0 OR a.atttypid IS NULL THEN false
                    WHEN opc.opcintype NOT IN (
                      'pg_catalog.anyarray'::regtype,
                      'pg_catalog.anyrange'::regtype,
                      'pg_catalog.anymultirange'::regtype,
                      'pg_catalog.record'::regtype
                    ) THEN true
                    ELSE (
                      WITH RECURSIVE hc(typid, depth) AS (
                        SELECT a.atttypid, 0
                        UNION ALL
                        SELECT next_oid, hc.depth + 1
                          FROM hc
                          JOIN pg_catalog.pg_type t ON t.oid = hc.typid
                          CROSS JOIN LATERAL (
                            SELECT t.typbasetype AS next_oid
                             WHERE t.typtype = 'd' AND t.typbasetype <> 0
                            UNION ALL
                            SELECT t.typelem AS next_oid
                             WHERE t.typelem <> 0 AND t.typlen = -1 AND t.typtype <> 'd'
                            UNION ALL
                            SELECT r.rngsubtype AS next_oid
                              FROM pg_catalog.pg_range r
                             WHERE t.typtype = 'r' AND r.rngtypid = t.oid
                            UNION ALL
                            SELECT r.rngsubtype AS next_oid
                              FROM pg_catalog.pg_range r
                             WHERE t.typtype = 'm' AND r.rngmultitypid = t.oid
                            UNION ALL
                            SELECT ca.atttypid AS next_oid
                              FROM pg_catalog.pg_attribute ca
                             WHERE t.typtype = 'c'
                               AND t.typrelid <> 0
                               AND ca.attrelid = t.typrelid
                               AND ca.attnum > 0
                               AND NOT ca.attisdropped
                          ) sub
                         WHERE hc.depth < 8
                      )
                      SELECT COALESCE(pg_catalog.bool_and(
                        t.typtype = 'e'
                        OR EXISTS (
                          SELECT 1
                            FROM pg_catalog.pg_opclass ho
                           WHERE ho.opcmethod = am.oid
                             AND ho.opcdefault
                             AND (
                               ho.opcintype = t.oid
                               OR EXISTS (
                                 SELECT 1
                                   FROM pg_catalog.pg_cast bc
                                  WHERE bc.castsource = t.oid
                                    AND bc.casttarget = ho.opcintype
                                    AND bc.castmethod = 'b'
                                    AND bc.castcontext = 'i'
                               )
                             )
                        )
                      ), false)
                        FROM hc
                        JOIN pg_catalog.pg_type t ON t.oid = hc.typid
                       WHERE NOT (t.typtype = 'd' AND t.typbasetype <> 0)
                         AND NOT (t.typelem <> 0 AND t.typlen = -1)
                         AND t.typtype NOT IN ('r', 'm', 'c')
                    )
                  END
                ), false)
                  FROM unnest(i.indkey::int2[]) WITH ORDINALITY AS k(attnum, ord)
                  LEFT JOIN unnest(i.indclass::oid[]) WITH ORDINALITY AS icls(opcoid, ord)
                    ON icls.ord = k.ord
                  LEFT JOIN pg_catalog.pg_opclass opc ON opc.oid = icls.opcoid
                  LEFT JOIN pg_catalog.pg_attribute a
                    ON a.attrelid = i.indrelid AND a.attnum = k.attnum AND k.attnum > 0
                 WHERE k.ord <= i.indnkeyatts
              )::text
            END AS hash_ops_supported
       FROM pg_catalog.pg_index i
       JOIN pg_catalog.pg_class tc ON tc.oid = i.indrelid
       JOIN pg_catalog.pg_class ic ON ic.oid = i.indexrelid
       JOIN pg_catalog.pg_am am ON am.oid = ic.relam
       JOIN pg_catalog.pg_namespace n ON n.oid = tc.relnamespace
      WHERE ${userNs}
        AND tc.relkind IN ('r', 'p', 'm')
        AND tc.relpersistence <> 't'
      ORDER BY n.nspname, tc.relname, ic.relname`,
  );

  // 8. Non-internal triggers (timing / level / events decoded from tgtype, partition inheritance)
  const triggersRes = await conn.query<{
    readonly nspname: string;
    readonly tablename: string;
    readonly tgname: string;
    readonly tgenabled: string;
    readonly tgtype: string;
    readonly tgdeferrable: string;
    readonly tginitdeferred: string;
    readonly is_constraint: string;
    readonly tgnewtable: string | null;
    readonly tgoldtable: string | null;
    readonly func_name: string;
    readonly tgdef: string;
    readonly has_when_clause: string;
    readonly is_partition_inherited: string;
    readonly parent_trigger_name: string | null;
  }>(
    `SELECT n.nspname,
            c.relname AS tablename,
            t.tgname,
            t.tgenabled::text AS tgenabled,
            t.tgtype::int4::text AS tgtype,
            t.tgdeferrable::text AS tgdeferrable,
            t.tginitdeferred::text AS tginitdeferred,
            (t.tgconstraint <> 0)::text AS is_constraint,
            t.tgnewtable::text AS tgnewtable,
            t.tgoldtable::text AS tgoldtable,
            ${qualifiedNameSql("fn.nspname", "p.proname")} AS func_name,
            pg_catalog.pg_get_triggerdef(t.oid) AS tgdef,
            (t.tgqual IS NOT NULL)::text AS has_when_clause,
            (t.tgparentid <> 0)::text AS is_partition_inherited,
            pt.tgname AS parent_trigger_name
       FROM pg_catalog.pg_trigger t
       JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
       JOIN pg_catalog.pg_proc p ON p.oid = t.tgfoid
       JOIN pg_catalog.pg_namespace fn ON fn.oid = p.pronamespace
       LEFT JOIN pg_catalog.pg_trigger pt ON pt.oid = t.tgparentid
      WHERE ${userNs}
        AND c.relpersistence <> 't'
        AND NOT t.tgisinternal
      ORDER BY n.nspname, c.relname, t.tgname`,
  );

  // 9. Non-_RETURN rewrite rules on tables, partitions, and views (rules execute with relation-owner rights)
  const rulesRes = await conn.query<{
    readonly nspname: string;
    readonly tablename: string;
    readonly rulename: string;
    readonly ev_type: string;
    readonly is_instead: string;
    readonly ev_enabled: string;
    readonly ruledef: string;
  }>(
    `SELECT n.nspname,
            c.relname AS tablename,
            rw.rulename,
            rw.ev_type::text AS ev_type,
            rw.is_instead::text AS is_instead,
            rw.ev_enabled::text AS ev_enabled,
            pg_catalog.pg_get_ruledef(rw.oid, true) AS ruledef
       FROM pg_catalog.pg_rewrite rw
       JOIN pg_catalog.pg_class c ON c.oid = rw.ev_class
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      WHERE ${userNs}
        AND c.relkind IN ('r', 'p', 'v')
        AND c.relpersistence <> 't'
        AND rw.rulename <> '_RETURN'
      ORDER BY n.nspname, c.relname, rw.rulename`,
  );

  // 10. User-defined PostgreSQL enum types and their ordered labels (`pg_enum.enumsortorder`)
  const enumsRes = await conn.query<{
    readonly nspname: string;
    readonly typname: string;
    readonly labels: string | null;
  }>(
    `SELECT n.nspname,
            t.typname,
            COALESCE(
              (
                SELECT pg_catalog.array_agg(e.enumlabel ORDER BY e.enumsortorder)::text
                  FROM pg_catalog.pg_enum e
                 WHERE e.enumtypid = t.oid
              ),
              '{}'
            ) AS labels
       FROM pg_catalog.pg_type t
       JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace
      WHERE ${userNs}
        AND t.typtype = 'e'
        AND NOT EXISTS (
          SELECT 1 FROM pg_catalog.pg_depend d
           WHERE d.classid = 'pg_catalog.pg_type'::regclass
             AND d.objid = t.oid
             AND d.deptype = 'e'
        )
      ORDER BY n.nspname, t.typname`,
  );

  // 11. Non-partition foreign tables attached to a parent table via plain INHERITS
  const foreignChildrenRes = await conn.query<{
    readonly nspname: string;
    readonly relname: string;
    readonly parent_schema: string;
    readonly parent_name: string;
  }>(
    `SELECT n.nspname,
            c.relname,
            pn.nspname AS parent_schema,
            p.relname AS parent_name
       FROM pg_catalog.pg_class c
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
       JOIN pg_catalog.pg_inherits i ON i.inhrelid = c.oid
       JOIN pg_catalog.pg_class p ON p.oid = i.inhparent
       JOIN pg_catalog.pg_namespace pn ON pn.oid = p.relnamespace
      WHERE (${userNs} OR ${userSchemaPredicate("pn")})
        AND c.relkind = 'f'
        AND NOT c.relispartition
        AND c.relpersistence <> 't'
      ORDER BY n.nspname, c.relname, pn.nspname, p.relname`,
  );

  const foreignTablesRes = await conn.query<{
    readonly nspname: string;
    readonly relname: string;
    readonly owner: string;
    readonly has_public_grants: string;
    readonly has_public_col_grants: string;
    readonly explicit_acl: string | null;
  }>(
    `SELECT n.nspname,
            c.relname,
            r.rolname AS owner,
            ${classHasPublicGrantsExpr("c")}::text AS has_public_grants,
            ${classHasPublicColumnGrantsExpr("c")}::text AS has_public_col_grants,
            ${classExplicitAclExpr("c")} AS explicit_acl
       FROM pg_catalog.pg_class c
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
       JOIN pg_catalog.pg_roles r ON r.oid = c.relowner
      WHERE ${userNs}
        AND c.relkind = 'f'
        AND NOT c.relispartition
        AND ${notExtensionMember("c")}
      ORDER BY n.nspname, c.relname`,
  );

  // 12. Internal constraint triggers (FK RI triggers & deferrable UNIQUE/PK recheck triggers)
  const constraintTriggersRes = await conn.query<{
    readonly trigger_schema: string;
    readonly trigger_table: string;
    readonly constraint_schema: string;
    readonly constraint_table: string;
    readonly constraint_name: string;
    readonly parent_constraint_schema: string | null;
    readonly parent_constraint_table: string | null;
    readonly parent_constraint_name: string | null;
    readonly ref_schema: string | null;
    readonly ref_table: string | null;
    readonly tgenabled: string;
    readonly tgtype: string;
    readonly tgdeferrable: string;
    readonly tginitdeferred: string;
    readonly func_name: string;
  }>(
    `SELECT n.nspname AS trigger_schema,
            c.relname AS trigger_table,
            cn.nspname AS constraint_schema,
            cc.relname AS constraint_table,
            con.conname AS constraint_name,
            pn.nspname AS parent_constraint_schema,
            pc.relname AS parent_constraint_table,
            pcon.conname AS parent_constraint_name,
            rn.nspname AS ref_schema,
            rc.relname AS ref_table,
            t.tgenabled::text AS tgenabled,
            t.tgtype::int4::text AS tgtype,
            t.tgdeferrable::text AS tgdeferrable,
            t.tginitdeferred::text AS tginitdeferred,
            ${qualifiedNameSql("fn.nspname", "p.proname")} AS func_name
       FROM pg_catalog.pg_trigger t
       JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
       JOIN pg_catalog.pg_constraint con ON con.oid = t.tgconstraint
       JOIN pg_catalog.pg_class cc ON cc.oid = con.conrelid
       JOIN pg_catalog.pg_namespace cn ON cn.oid = cc.relnamespace
       LEFT JOIN pg_catalog.pg_constraint pcon ON pcon.oid = con.conparentid AND con.conparentid <> 0
       LEFT JOIN pg_catalog.pg_class pc ON pc.oid = pcon.conrelid
       LEFT JOIN pg_catalog.pg_namespace pn ON pn.oid = pc.relnamespace
       LEFT JOIN pg_catalog.pg_class rc ON rc.oid = con.confrelid
       LEFT JOIN pg_catalog.pg_namespace rn ON rn.oid = rc.relnamespace
       JOIN pg_catalog.pg_proc p ON p.oid = t.tgfoid
       JOIN pg_catalog.pg_namespace fn ON fn.oid = p.pronamespace
      WHERE (${userNs} OR ${userSchemaPredicate("cn")})
        AND c.relpersistence <> 't'
        AND t.tgisinternal
        AND t.tgconstraint <> 0
      ORDER BY n.nspname, c.relname, cn.nspname, cc.relname, con.conname,
               ${qualifiedNameSql("fn.nspname", "p.proname")}, t.tgtype, t.tgenabled,
               t.tgdeferrable, t.tginitdeferred`,
  );

  // 13. Installed extensions and their pg_depend (deptype = 'e') member inventories so
  //     ALTER EXTENSION ... ADD TABLE/FUNCTION/... can never hide user objects from verification.
  const extensionsRes = await conn.query<{
    readonly extname: string;
    readonly extversion: string;
    readonly extschema: string;
    readonly owner: string;
    readonly owner_is_bootstrap_superuser: string;
    readonly members: string | null;
  }>(
    `SELECT e.extname,
            e.extversion,
            n.nspname AS extschema,
            r.rolname AS owner,
            (e.extowner = 10)::text AS owner_is_bootstrap_superuser,
            (
              SELECT pg_catalog.array_agg(
                id.type || ':' || id.identity
                ORDER BY id.type, id.identity
              )::text
                FROM pg_catalog.pg_depend d
                CROSS JOIN LATERAL pg_catalog.pg_identify_object(d.classid, d.objid, d.objsubid) AS id
               WHERE d.refclassid = 'pg_catalog.pg_extension'::regclass
                 AND d.refobjid = e.oid
                 AND d.deptype = 'e'
            ) AS members
       FROM pg_catalog.pg_extension e
       JOIN pg_catalog.pg_namespace n ON n.oid = e.extnamespace
       JOIN pg_catalog.pg_roles r ON r.oid = e.extowner
      ORDER BY e.extname`,
  );

  const mapPartitionStrategy = (raw: string | null): "r" | "l" | "h" | null => {
    if (raw === "r" || raw === "l" || raw === "h") return raw;
    return null;
  };
  const mapReplicaIdentity = (raw: string | null): "d" | "n" | "f" | "i" => {
    if (raw === "n" || raw === "f" || raw === "i") return raw;
    return "d";
  };

  const tableColumns: CatalogColumnInfo[] = [];
  const matviewColumnsByRel = new Map<string, CatalogColumnInfo[]>();
  for (const c of colsRes.rows) {
    const seqReadable = c.seq_readable !== null ? parsePgBool(c.seq_readable) : undefined;
    const seqState =
      c.seq_schema !== null && c.seq_name !== null
        ? seqStateByKey.get(`${c.seq_schema}\0${c.seq_name}`)
        : undefined;
    const colInfo: CatalogColumnInfo = {
      schema: c.nspname,
      table: c.tablename,
      name: c.attname,
      pgType: c.pg_type,
      notNull: parsePgBool(c.attnotnull),
      hasDefault: parsePgBool(c.atthasdef),
      generated: c.attgenerated !== "",
      defaultExpr: c.default_expr,
      generatedKind: mapGeneratedKind(c.attgenerated),
      identity: mapIdentityKind(c.attidentity),
      storage: mapColumnStorage(c.attstorage),
      compression: mapColumnCompression(c.attcompression),
      typeKind: c.type_kind,
      typeLen: Number.parseInt(c.type_len, 10),
      typeAlign:
        c.type_align === "c" || c.type_align === "s" || c.type_align === "i" || c.type_align === "d"
          ? c.type_align
          : undefined,
      typeSchema: c.type_schema,
      typeName: c.type_name,
      typeMod: Number.parseInt(c.type_mod, 10),
      isDomain: parsePgBool(c.is_domain ?? false),
      isDirectDomain: parsePgBool(c.is_direct_domain ?? false),
      domainHasDefault: parsePgBool(c.domain_has_default ?? false),
      domainHasConstraints: parsePgBool(c.domain_has_constraints ?? false),
      identitySequence:
        c.seq_type !== null &&
        c.seq_start !== null &&
        c.seq_increment !== null &&
        c.seq_min !== null &&
        c.seq_max !== null &&
        c.seq_cache !== null &&
        c.seq_cycle !== null
          ? {
              ...(c.seq_schema !== null ? { schema: c.seq_schema } : {}),
              ...(c.seq_name !== null ? { name: c.seq_name } : {}),
              dataType: c.seq_type,
              start: c.seq_start,
              increment: c.seq_increment,
              minValue: c.seq_min,
              maxValue: c.seq_max,
              cache: c.seq_cache,
              cycle: parsePgBool(c.seq_cycle),
              persistence: c.seq_persistence === "u" ? ("u" as const) : ("p" as const),
              ...(seqReadable !== undefined ? { readable: seqReadable } : {}),
              ...(seqState !== undefined
                ? { lastValue: seqState.lastValue, isCalled: seqState.isCalled }
                : {}),
            }
          : null,
      collation: c.collation_name,
    };
    if (c.relkind === "m") {
      const mk = `${c.nspname}\0${c.tablename}`;
      const list = matviewColumnsByRel.get(mk) ?? [];
      list.push(colInfo);
      matviewColumnsByRel.set(mk, list);
    } else {
      tableColumns.push(colInfo);
    }
  }

  return {
    schemas: schemasRes.rows.map((s) => s.nspname),
    schemaDetails: schemasRes.rows.map((s) => {
      const schemaGrants = grantInfo(s.explicit_acl, s.owner);
      return {
        name: s.nspname,
        owner: s.owner,
        hasPublicUsage: parsePgBool(s.has_public_usage),
        hasPublicCreate: parsePgBool(s.has_public_create),
        usageByRole: roleFlagMap(runtimeRoles, s.usage_roles),
        usageByTrackedRole: roleFlagMap(trackedRoles, s.usage_roles),
        grants: schemaGrants.grants,
        explicitAcl: schemaGrants.explicitAcl,
      };
    }),
    tables: tablesRes.rows.map((t) => ({
      schema: t.nspname,
      name: t.relname,
      owner: t.owner,
      rlsEnabled: parsePgBool(t.rls),
      rlsForced: parsePgBool(t.force_rls),
      hasPublicGrants: parsePgBool(t.has_public_grants),
      hasPublicColumnGrants: parsePgBool(t.has_public_col_grants),
      comment: t.comment,
      isPartitioned: t.relkind === "p",
      partitionKey: t.partition_key,
      persistence: t.persistence === "u" ? ("u" as const) : ("p" as const),
      replicaIdentity: mapReplicaIdentity(t.replica_identity),
      inherits: parsePgTextArray(t.inherits),
      ...grantInfo(t.explicit_acl, t.owner),
      reloptions: parsePgTextArray(t.reloptions),
      physicalAttCount: Number.parseInt(t.relnatts, 10),
    })),
    partitions: partitionsRes.rows.map((p) => ({
      schema: p.nspname,
      name: p.relname,
      owner: p.owner,
      parentSchema: p.parent_schema,
      parentName: p.parent_name,
      rlsEnabled: parsePgBool(p.rls),
      rlsForced: parsePgBool(p.force_rls),
      directAppGrants: parsePgTextArray(p.direct_grants),
      hasPublicGrants: parsePgBool(p.has_public_grants),
      hasPublicColumnGrants: parsePgBool(p.has_public_col_grants),
      partitionBound: p.partition_bound,
      isPartitioned: p.relkind === "p",
      isForeign: p.relkind === "f",
      partitionKey: p.partition_key,
      partitionStrategy: mapPartitionStrategy(p.partition_strategy),
      hasPartitionExpressions: parsePgBool(p.has_partition_expressions),
      detachPending: parsePgBool(p.detach_pending),
      persistence: p.persistence === "u" ? ("u" as const) : ("p" as const),
      replicaIdentity: mapReplicaIdentity(p.replica_identity),
      reloptions: parsePgTextArray(p.reloptions),
      physicalAttCount: Number.parseInt(p.relnatts, 10),
      ...grantInfo(p.explicit_acl, p.owner),
    })),
    foreignTables: foreignTablesRes.rows.map((f) => ({
      schema: f.nspname,
      name: f.relname,
      owner: f.owner,
      hasPublicGrants: parsePgBool(f.has_public_grants),
      hasPublicColumnGrants: parsePgBool(f.has_public_col_grants),
      ...grantInfo(f.explicit_acl, f.owner),
    })),
    foreignInheritanceChildren: foreignChildrenRes.rows.map((fc) => ({
      schema: fc.nspname,
      name: fc.relname,
      parentSchema: fc.parent_schema,
      parentName: fc.parent_name,
    })),
    views: viewsRes.rows.map((v) => {
      const viewGrants = grantInfo(v.explicit_acl, v.owner);
      return {
        schema: v.nspname,
        name: v.relname,
        owner: v.owner,
        reloptions: parsePgTextArray(v.reloptions),
        definition: v.definition,
        hasPublicGrants: parsePgBool(v.has_public_grants),
        grants: viewGrants.grants,
        explicitAcl: viewGrants.explicitAcl,
        selectByRole: roleFlagMap(runtimeRoles, v.select_roles),
        writeByRole: roleFlagMap(runtimeRoles, v.write_roles),
        columnDefaults: parseJsonStringMap(v.column_defaults),
        reads: ((v.reads === null ? [] : JSON.parse(v.reads)) as readonly [string, string][]).map(
          ([schema, name]) => ({ schema, name }),
        ),
      };
    }),
    matviews: matviewsRes.rows.map((m) => ({
      schema: m.nspname,
      name: m.relname,
      owner: m.owner,
      definition: m.definition,
      hasPublicGrants: parsePgBool(m.has_public_grants),
      selectByRole: roleFlagMap(runtimeRoles, m.select_roles),
      populated: parsePgBool(m.relispopulated),
      referencedTables: [...parsePgTextArray(m.ref_tables)].sort(),
      reloptions: parsePgTextArray(m.reloptions),
      columns: matviewColumnsByRel.get(`${m.nspname}\0${m.relname}`) ?? [],
      ...grantInfo(m.explicit_acl, m.owner),
    })),
    columns: tableColumns,
    policies: policiesRes.rows.map((p) => ({
      schema: p.nspname,
      table: p.tablename,
      name: p.polname,
      permissive: parsePgBool(p.polpermissive),
      command: mapPgPolicyCmd(p.polcmd),
      roles: parsePgTextArray(p.roles),
      qual: p.qual,
      withCheck: p.with_check,
      referencedFunctions: parsePgTextArray(p.referenced_functions),
    })),
    constraints: constraintsRes.rows.map((c) => ({
      schema: c.nspname,
      table: c.tablename,
      name: c.conname,
      type: c.contype,
      validated: parsePgBool(c.convalidated),
      enforced: parsePgBool(c.conenforced),
      deferrable: parsePgBool(c.condeferrable),
      initDeferred: parsePgBool(c.condeferred),
      deleteAction: c.confdeltype,
      updateAction: c.confupdtype,
      deleteSetColumns: parsePgTextArray(c.del_set_cols),
      columns: parsePgTextArray(c.cols),
      refSchema: c.ref_schema,
      refTable: c.ref_table,
      refColumns: parsePgTextArray(c.ref_cols),
      definition: c.condef,
      isLocal: parsePgBool(c.conislocal),
      parentSchema: c.parent_schema,
      parentTable: c.parent_table,
      parentName: c.parent_name,
    })),
    indexes: indexesRes.rows.map((i) => ({
      schema: i.nspname,
      table: i.tablename,
      name: i.indexname,
      valid: parsePgBool(i.indisvalid),
      ready: parsePgBool(i.indisready),
      unique: parsePgBool(i.indisunique),
      method: i.amname,
      columns: parsePgTextArray(i.key_cols),
      includeColumns: parsePgTextArray(i.include_cols),
      predicate: i.predicate,
      definition: i.indexdef,
      backsConstraint: parsePgBool(i.backs_constraint),
      hasExpressions: parsePgBool(i.has_expressions),
      isPartitionInherited: parsePgBool(i.is_partition_inherited),
      isReplicaIdentity: parsePgBool(i.indisreplident),
      isClustered: parsePgBool(i.indisclustered),
      ...(i.hash_ops_supported !== null
        ? { hashOpsSupported: parsePgBool(i.hash_ops_supported) }
        : {}),
    })),
    triggers: triggersRes.rows.map((t) => {
      const decoded = decodeTriggerType(Number.parseInt(t.tgtype, 10));
      return {
        schema: t.nspname,
        table: t.tablename,
        name: t.tgname,
        enabled: t.tgenabled,
        deferrable: parsePgBool(t.tgdeferrable),
        initDeferred: parsePgBool(t.tginitdeferred),
        isConstraintTrigger: parsePgBool(t.is_constraint),
        timing: decoded.timing,
        level: decoded.level,
        events: decoded.events,
        newTable: t.tgnewtable,
        oldTable: t.tgoldtable,
        functionName: t.func_name,
        definition: t.tgdef,
        whenClause: extractTriggerWhenClause(t.tgdef, parsePgBool(t.has_when_clause)),
        isPartitionInherited: parsePgBool(t.is_partition_inherited),
        parentTriggerName: t.parent_trigger_name,
      };
    }),
    constraintTriggers: constraintTriggersRes.rows.map((t) => {
      const decoded = decodeTriggerType(Number.parseInt(t.tgtype, 10));
      return {
        schema: t.trigger_schema,
        table: t.trigger_table,
        constraintSchema: t.constraint_schema,
        constraintTable: t.constraint_table,
        constraintName: t.constraint_name,
        parentConstraintSchema: t.parent_constraint_schema,
        parentConstraintTable: t.parent_constraint_table,
        parentConstraintName: t.parent_constraint_name,
        refSchema: t.ref_schema,
        refTable: t.ref_table,
        enabled: t.tgenabled,
        timing: decoded.timing,
        level: decoded.level,
        events: decoded.events,
        deferrable: parsePgBool(t.tgdeferrable),
        initDeferred: parsePgBool(t.tginitdeferred),
        functionName: t.func_name,
      };
    }),
    rules: rulesRes.rows.map((rw) => ({
      schema: rw.nspname,
      table: rw.tablename,
      name: rw.rulename,
      event: rw.ev_type,
      instead: parsePgBool(rw.is_instead),
      enabled: rw.ev_enabled,
      definition: rw.ruledef,
    })),
    enums: enumsRes.rows.map((e) => ({
      schema: e.nspname,
      name: e.typname,
      labels: parsePgTextArray(e.labels),
    })),
    extensions: extensionsRes.rows.map((e) => ({
      name: e.extname,
      version: e.extversion,
      schema: e.extschema,
      owner: e.owner,
      ownerIsBootstrapSuperuser: parsePgBool(e.owner_is_bootstrap_superuser),
      members: parsePgTextArray(e.members),
    })),
  };
}
