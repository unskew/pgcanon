/**
 * Core invariant: Queries PostgreSQL 18+ structural catalog objects (tables via
 * `pg_get_acl()`, child partitions, views/matviews, columns, RLS policies,
 * PG 18 `conenforced`/`contype='n'` constraints, indexes, and triggers) under
 * the caller's `SET LOCAL search_path = pg_catalog`, excluding extension-owned
 * objects and temp relations.
 */

import {
  type CatalogColumnInfo,
  type CatalogConstraintInfo,
  type CatalogIndexInfo,
  type CatalogMatviewInfo,
  type CatalogPartitionInfo,
  type CatalogPolicyInfo,
  type CatalogTableInfo,
  type CatalogTriggerInfo,
  type CatalogViewInfo,
  mapPgPolicyCmd,
  parsePgBool,
  parsePgTextArray,
} from "./catalog-types.js";
import type { PgConnection } from "./driver.js";

export interface CatalogObjectsPart {
  readonly tables: readonly CatalogTableInfo[];
  readonly partitions: readonly CatalogPartitionInfo[];
  readonly views: readonly CatalogViewInfo[];
  readonly matviews: readonly CatalogMatviewInfo[];
  readonly columns: readonly CatalogColumnInfo[];
  readonly policies: readonly CatalogPolicyInfo[];
  readonly constraints: readonly CatalogConstraintInfo[];
  readonly indexes: readonly CatalogIndexInfo[];
  readonly triggers: readonly CatalogTriggerInfo[];
}

export async function introspectSchemaObjects(conn: PgConnection): Promise<CatalogObjectsPart> {
  // 1. User tables in public (excluding extensions, temp tables, child partitions)
  const tablesRes = await conn.query<{
    readonly relname: string;
    readonly owner: string;
    readonly rls: string;
    readonly force_rls: string;
    readonly has_public_grants: string;
    readonly comment: string | null;
    readonly relkind: string;
  }>(
    `SELECT c.relname,
            r.rolname AS owner,
            c.relrowsecurity::text AS rls,
            c.relforcerowsecurity::text AS force_rls,
            EXISTS (
              SELECT 1
                FROM pg_catalog.aclexplode(
                  COALESCE(
                    pg_catalog.pg_get_acl('pg_catalog.pg_class'::regclass, c.oid, 0),
                    ARRAY[]::aclitem[]
                  )
                ) a
               WHERE a.grantee = 0
            )::text AS has_public_grants,
            pg_catalog.obj_description(c.oid, 'pg_class') AS comment,
            c.relkind::text AS relkind
       FROM pg_catalog.pg_class c
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
       JOIN pg_catalog.pg_roles r ON r.oid = c.relowner
      WHERE n.nspname = 'public'
        AND c.relkind IN ('r', 'p')
        AND c.relpersistence <> 't'
        AND NOT c.relispartition
        AND NOT EXISTS (
          SELECT 1 FROM pg_catalog.pg_depend d
           WHERE d.classid = 'pg_catalog.pg_class'::regclass
             AND d.objid = c.oid
             AND d.deptype = 'e'
        )
      ORDER BY c.relname`,
  );

  // 2. Child partitions in public
  const partitionsRes = await conn.query<{
    readonly relname: string;
    readonly parent_name: string;
    readonly rls: string;
    readonly force_rls: string;
    readonly web_priv: string;
    readonly worker_priv: string;
  }>(
    `SELECT c.relname,
            p.relname AS parent_name,
            c.relrowsecurity::text AS rls,
            c.relforcerowsecurity::text AS force_rls,
            (pg_catalog.has_table_privilege('app_web', c.oid, 'SELECT,INSERT,UPDATE,DELETE'))::text AS web_priv,
            (pg_catalog.has_table_privilege('app_worker', c.oid, 'SELECT,INSERT,UPDATE,DELETE'))::text AS worker_priv
       FROM pg_catalog.pg_class c
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
       JOIN pg_catalog.pg_inherits i ON i.inhrelid = c.oid
       JOIN pg_catalog.pg_class p ON p.oid = i.inhparent
      WHERE n.nspname = 'public'
        AND c.relispartition
        AND c.relpersistence <> 't'`,
  );

  // 3. Views and materialized views
  const viewsRes = await conn.query<{
    readonly relname: string;
    readonly owner: string;
    readonly reloptions: string | null;
  }>(
    `SELECT c.relname,
            r.rolname AS owner,
            c.reloptions::text AS reloptions
       FROM pg_catalog.pg_class c
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
       JOIN pg_catalog.pg_roles r ON r.oid = c.relowner
      WHERE n.nspname = 'public'
        AND c.relkind = 'v'
        AND c.relpersistence <> 't'
        AND NOT EXISTS (
          SELECT 1 FROM pg_catalog.pg_depend d
           WHERE d.classid = 'pg_catalog.pg_class'::regclass
             AND d.objid = c.oid
             AND d.deptype = 'e'
        )
      ORDER BY c.relname`,
  );

  const matviewsRes = await conn.query<{
    readonly relname: string;
    readonly ref_tables: string | null;
  }>(
    `SELECT mv.relname,
            (
              SELECT pg_catalog.array_agg(DISTINCT refc.relname ORDER BY refc.relname)::text
                FROM pg_catalog.pg_rewrite rw
                JOIN pg_catalog.pg_depend dep ON dep.objid = rw.oid
                JOIN pg_catalog.pg_class refc ON refc.oid = dep.refobjid
                JOIN pg_catalog.pg_namespace refn ON refn.oid = refc.relnamespace
               WHERE rw.ev_class = mv.oid
                 AND dep.refclassid = 'pg_catalog.pg_class'::regclass
                 AND refc.oid <> mv.oid
                 AND refn.nspname = 'public'
                 AND refc.relkind IN ('r', 'p')
            ) AS ref_tables
       FROM pg_catalog.pg_class mv
       JOIN pg_catalog.pg_namespace n ON n.oid = mv.relnamespace
      WHERE n.nspname = 'public'
        AND mv.relkind = 'm'`,
  );

  // 4. Columns
  const colsRes = await conn.query<{
    readonly tablename: string;
    readonly attname: string;
    readonly pg_type: string;
    readonly attnotnull: string;
    readonly atthasdef: string;
    readonly attgenerated: string;
  }>(
    `SELECT c.relname AS tablename,
            a.attname,
            pg_catalog.format_type(a.atttypid, a.atttypmod) AS pg_type,
            a.attnotnull::text AS attnotnull,
            a.atthasdef::text AS atthasdef,
            a.attgenerated::text AS attgenerated
       FROM pg_catalog.pg_attribute a
       JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname = 'public'
        AND c.relkind IN ('r', 'p')
        AND c.relpersistence <> 't'
        AND NOT c.relispartition
        AND a.attnum > 0
        AND NOT a.attisdropped
      ORDER BY c.relname, a.attnum`,
  );

  // 5. Complete RLS policies (deparsed via pg_get_expr)
  const policiesRes = await conn.query<{
    readonly tablename: string;
    readonly polname: string;
    readonly polpermissive: string;
    readonly polcmd: string;
    readonly roles: string;
    readonly qual: string | null;
    readonly with_check: string | null;
  }>(
    `SELECT c.relname AS tablename,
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
            pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid) AS with_check
       FROM pg_catalog.pg_policy p
       JOIN pg_catalog.pg_class c ON c.oid = p.polrelid
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname = 'public'
      ORDER BY c.relname, p.polname`,
  );

  // 6. Constraints (PG 18 conenforced + contype = 'n' included)
  const constraintsRes = await conn.query<{
    readonly tablename: string;
    readonly conname: string;
    readonly contype: string;
    readonly convalidated: string;
    readonly conenforced: string;
    readonly condeferrable: string;
    readonly condeferred: string;
    readonly confdeltype: string;
    readonly cols: string | null;
    readonly ref_table: string | null;
    readonly ref_cols: string | null;
    readonly condef: string;
  }>(
    `SELECT c.relname AS tablename,
            con.conname,
            con.contype::text AS contype,
            con.convalidated::text AS convalidated,
            con.conenforced::text AS conenforced,
            con.condeferrable::text AS condeferrable,
            con.condeferred::text AS condeferred,
            con.confdeltype::text AS confdeltype,
            (
              SELECT pg_catalog.array_agg(a.attname ORDER BY ord)::text
                FROM unnest(con.conkey) WITH ORDINALITY AS k(attnum, ord)
                JOIN pg_catalog.pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = k.attnum
            ) AS cols,
            rc.relname AS ref_table,
            (
              SELECT pg_catalog.array_agg(a.attname ORDER BY ord)::text
                FROM unnest(con.confkey) WITH ORDINALITY AS k(attnum, ord)
                JOIN pg_catalog.pg_attribute a ON a.attrelid = con.confrelid AND a.attnum = k.attnum
            ) AS ref_cols,
            pg_catalog.pg_get_constraintdef(con.oid) AS condef
       FROM pg_catalog.pg_constraint con
       JOIN pg_catalog.pg_class c ON c.oid = con.conrelid
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
       LEFT JOIN pg_catalog.pg_class rc ON rc.oid = con.confrelid
      WHERE n.nspname = 'public'
        AND c.relkind IN ('r', 'p')
        AND NOT c.relispartition
      ORDER BY c.relname, con.conname`,
  );

  // 7. Indexes (indisvalid AND indisready)
  const indexesRes = await conn.query<{
    readonly tablename: string;
    readonly indexname: string;
    readonly indisvalid: string;
    readonly indisready: string;
    readonly indisunique: string;
    readonly indexdef: string;
  }>(
    `SELECT tc.relname AS tablename,
            ic.relname AS indexname,
            i.indisvalid::text AS indisvalid,
            i.indisready::text AS indisready,
            i.indisunique::text AS indisunique,
            pg_catalog.pg_get_indexdef(i.indexrelid) AS indexdef
       FROM pg_catalog.pg_index i
       JOIN pg_catalog.pg_class tc ON tc.oid = i.indrelid
       JOIN pg_catalog.pg_class ic ON ic.oid = i.indexrelid
       JOIN pg_catalog.pg_namespace n ON n.oid = tc.relnamespace
      WHERE n.nspname = 'public'
        AND NOT tc.relispartition
      ORDER BY tc.relname, ic.relname`,
  );

  // 8. Non-internal triggers
  const triggersRes = await conn.query<{
    readonly tablename: string;
    readonly tgname: string;
    readonly tgenabled: string;
    readonly tgdeferrable: string;
    readonly tginitdeferred: string;
    readonly func_name: string;
  }>(
    `SELECT c.relname AS tablename,
            t.tgname,
            t.tgenabled::text AS tgenabled,
            t.tgdeferrable::text AS tgdeferrable,
            t.tginitdeferred::text AS tginitdeferred,
            fn.nspname || '.' || p.proname AS func_name
       FROM pg_catalog.pg_trigger t
       JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
       JOIN pg_catalog.pg_proc p ON p.oid = t.tgfoid
       JOIN pg_catalog.pg_namespace fn ON fn.oid = p.pronamespace
      WHERE n.nspname = 'public'
        AND NOT t.tgisinternal
      ORDER BY c.relname, t.tgname`,
  );

  return {
    tables: tablesRes.rows.map((t) => ({
      schema: "public",
      name: t.relname,
      owner: t.owner,
      rlsEnabled: parsePgBool(t.rls),
      rlsForced: parsePgBool(t.force_rls),
      hasPublicGrants: parsePgBool(t.has_public_grants),
      comment: t.comment,
      isPartitioned: t.relkind === "p",
    })),
    partitions: partitionsRes.rows.map((p) => {
      const grants: string[] = [];
      if (parsePgBool(p.web_priv)) grants.push("app_web");
      if (parsePgBool(p.worker_priv)) grants.push("app_worker");
      return {
        schema: "public",
        name: p.relname,
        parentName: p.parent_name,
        rlsEnabled: parsePgBool(p.rls),
        rlsForced: parsePgBool(p.force_rls),
        directAppGrants: grants,
      };
    }),
    views: viewsRes.rows.map((v) => ({
      schema: "public",
      name: v.relname,
      owner: v.owner,
      reloptions: parsePgTextArray(v.reloptions),
    })),
    matviews: matviewsRes.rows.map((m) => ({
      schema: "public",
      name: m.relname,
      referencedTables: parsePgTextArray(m.ref_tables),
    })),
    columns: colsRes.rows.map((c) => ({
      table: c.tablename,
      name: c.attname,
      pgType: c.pg_type,
      notNull: parsePgBool(c.attnotnull),
      hasDefault: parsePgBool(c.atthasdef),
      generated: c.attgenerated !== "",
    })),
    policies: policiesRes.rows.map((p) => ({
      table: p.tablename,
      name: p.polname,
      permissive: parsePgBool(p.polpermissive),
      command: mapPgPolicyCmd(p.polcmd),
      roles: parsePgTextArray(p.roles),
      qual: p.qual,
      withCheck: p.with_check,
    })),
    constraints: constraintsRes.rows.map((c) => ({
      table: c.tablename,
      name: c.conname,
      type: c.contype,
      validated: parsePgBool(c.convalidated),
      enforced: parsePgBool(c.conenforced),
      deferrable: parsePgBool(c.condeferrable),
      initDeferred: parsePgBool(c.condeferred),
      deleteAction: c.confdeltype,
      columns: parsePgTextArray(c.cols),
      refTable: c.ref_table,
      refColumns: parsePgTextArray(c.ref_cols),
      definition: c.condef,
    })),
    indexes: indexesRes.rows.map((i) => ({
      table: i.tablename,
      name: i.indexname,
      valid: parsePgBool(i.indisvalid),
      ready: parsePgBool(i.indisready),
      unique: parsePgBool(i.indisunique),
      definition: i.indexdef,
    })),
    triggers: triggersRes.rows.map((t) => ({
      table: t.tablename,
      name: t.tgname,
      enabled: t.tgenabled,
      deferrable: parsePgBool(t.tgdeferrable),
      initDeferred: parsePgBool(t.tginitdeferred),
      functionName: t.func_name,
    })),
  };
}
