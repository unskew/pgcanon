/**
 * Core invariant: Queries PostgreSQL 18+ structural catalog objects (tables via
 * `pg_get_acl()`, child partitions, views/matviews, columns, RLS policies,
 * PG 18 `conenforced`/`contype='n'` constraints, indexes, and triggers) across
 * EVERY non-system schema under the caller's `SET LOCAL search_path = pg_catalog`,
 * excluding extension-owned objects and temp relations.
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
  decodeTriggerType,
  mapPgPolicyCmd,
  parsePgBool,
  parsePgTextArray,
} from "./catalog-types.js";
import type { PgConnection } from "./driver.js";

export interface CatalogObjectsPart {
  readonly schemas: readonly string[];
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

/** SQL predicate over a `pg_namespace` alias selecting user (non-system) schemas. */
export function userSchemaPredicate(alias: string): string {
  return `(${alias}.nspname NOT IN ('pg_catalog', 'information_schema')
           AND ${alias}.nspname !~ '^pg_toast'
           AND ${alias}.nspname !~ '^pg_temp_')`;
}

const NOT_EXTENSION_MEMBER = `NOT EXISTS (
          SELECT 1 FROM pg_catalog.pg_depend d
           WHERE d.classid = 'pg_catalog.pg_class'::regclass
             AND d.objid = c.oid
             AND d.deptype = 'e'
        )`;

export async function introspectSchemaObjects(
  conn: PgConnection,
  runtimeRoles: readonly string[],
): Promise<CatalogObjectsPart> {
  const userNs = userSchemaPredicate("n");

  const schemasRes = await conn.query<{ readonly nspname: string }>(
    `SELECT n.nspname
       FROM pg_catalog.pg_namespace n
      WHERE ${userNs}
        AND NOT EXISTS (
          SELECT 1 FROM pg_catalog.pg_depend d
           WHERE d.classid = 'pg_catalog.pg_namespace'::regclass
             AND d.objid = n.oid
             AND d.deptype = 'e'
        )
      ORDER BY n.nspname`,
  );

  // 1. User tables in every non-system schema (excluding extensions, temp tables, child partitions)
  const tablesRes = await conn.query<{
    readonly nspname: string;
    readonly relname: string;
    readonly owner: string;
    readonly rls: string;
    readonly force_rls: string;
    readonly has_public_grants: string;
    readonly comment: string | null;
    readonly relkind: string;
  }>(
    `SELECT n.nspname,
            c.relname,
            r.rolname AS owner,
            c.relrowsecurity::text AS rls,
            c.relforcerowsecurity::text AS force_rls,
            (CASE
              WHEN pg_catalog.array_ndims(
                pg_catalog.pg_get_acl('pg_catalog.pg_class'::regclass, c.oid, 0)
              ) = 1 THEN EXISTS (
                SELECT 1
                  FROM pg_catalog.aclexplode(
                    pg_catalog.pg_get_acl('pg_catalog.pg_class'::regclass, c.oid, 0)
                  ) a
                 WHERE a.grantee = 0
              )
              ELSE false
            END)::text AS has_public_grants,
            pg_catalog.obj_description(c.oid, 'pg_class') AS comment,
            c.relkind::text AS relkind
       FROM pg_catalog.pg_class c
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
       JOIN pg_catalog.pg_roles r ON r.oid = c.relowner
      WHERE ${userNs}
        AND c.relkind IN ('r', 'p')
        AND c.relpersistence <> 't'
        AND NOT c.relispartition
        AND ${NOT_EXTENSION_MEMBER}
      ORDER BY n.nspname, c.relname`,
  );

  // 2. Child partitions (any role in `runtimeRoles` holding direct DML is a leak)
  const partitionsRes = await conn.query<{
    readonly nspname: string;
    readonly relname: string;
    readonly parent_schema: string;
    readonly parent_name: string;
    readonly rls: string;
    readonly force_rls: string;
    readonly direct_grants: string | null;
  }>(
    `SELECT n.nspname,
            c.relname,
            pn.nspname AS parent_schema,
            p.relname AS parent_name,
            c.relrowsecurity::text AS rls,
            c.relforcerowsecurity::text AS force_rls,
            (
              SELECT pg_catalog.array_agg(rr ORDER BY rr)::text
                FROM unnest($1::text[]) AS rr
               WHERE pg_catalog.has_table_privilege(rr, c.oid, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
            ) AS direct_grants
       FROM pg_catalog.pg_class c
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
       JOIN pg_catalog.pg_inherits i ON i.inhrelid = c.oid
       JOIN pg_catalog.pg_class p ON p.oid = i.inhparent
       JOIN pg_catalog.pg_namespace pn ON pn.oid = p.relnamespace
      WHERE ${userNs}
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
  }>(
    `SELECT n.nspname,
            c.relname,
            r.rolname AS owner,
            c.reloptions::text AS reloptions
       FROM pg_catalog.pg_class c
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
       JOIN pg_catalog.pg_roles r ON r.oid = c.relowner
      WHERE ${userNs}
        AND c.relkind = 'v'
        AND c.relpersistence <> 't'
        AND ${NOT_EXTENSION_MEMBER}
      ORDER BY n.nspname, c.relname`,
  );

  // Matviews: resolve base tables transitively through views / nested matviews (Fable L8).
  const matviewsRes = await conn.query<{
    readonly nspname: string;
    readonly relname: string;
    readonly ref_tables: string | null;
  }>(
    `WITH RECURSIVE deps(root, relid, depth) AS (
       SELECT mv.oid, mv.oid, 0
         FROM pg_catalog.pg_class mv
        WHERE mv.relkind = 'm'
       UNION
       SELECT d.root, dep.refobjid, d.depth + 1
         FROM deps d
         JOIN pg_catalog.pg_class cur ON cur.oid = d.relid
         JOIN pg_catalog.pg_rewrite rw ON rw.ev_class = cur.oid
         JOIN pg_catalog.pg_depend dep
           ON dep.classid = 'pg_catalog.pg_rewrite'::regclass
          AND dep.objid = rw.oid
          AND dep.refclassid = 'pg_catalog.pg_class'::regclass
          AND dep.refobjid <> cur.oid
        WHERE cur.relkind IN ('m', 'v')
          AND d.depth < 32
     )
     SELECT n.nspname,
            mv.relname,
            (
              SELECT pg_catalog.array_agg(DISTINCT refn.nspname || '.' || refc.relname)::text
                FROM deps d
                JOIN pg_catalog.pg_class refc ON refc.oid = d.relid
                JOIN pg_catalog.pg_namespace refn ON refn.oid = refc.relnamespace
               WHERE d.root = mv.oid
                 AND refc.relkind IN ('r', 'p')
            ) AS ref_tables
       FROM pg_catalog.pg_class mv
       JOIN pg_catalog.pg_namespace n ON n.oid = mv.relnamespace
      WHERE ${userNs}
        AND mv.relkind = 'm'
      ORDER BY n.nspname, mv.relname`,
  );

  // 4. Columns
  const colsRes = await conn.query<{
    readonly nspname: string;
    readonly tablename: string;
    readonly attname: string;
    readonly pg_type: string;
    readonly attnotnull: string;
    readonly atthasdef: string;
    readonly attgenerated: string;
  }>(
    `SELECT n.nspname,
            c.relname AS tablename,
            a.attname,
            pg_catalog.format_type(a.atttypid, a.atttypmod) AS pg_type,
            a.attnotnull::text AS attnotnull,
            a.atthasdef::text AS atthasdef,
            a.attgenerated::text AS attgenerated
       FROM pg_catalog.pg_attribute a
       JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      WHERE ${userNs}
        AND c.relkind IN ('r', 'p')
        AND c.relpersistence <> 't'
        AND NOT c.relispartition
        AND a.attnum > 0
        AND NOT a.attisdropped
      ORDER BY n.nspname, c.relname, a.attnum`,
  );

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
            pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid) AS with_check
       FROM pg_catalog.pg_policy p
       JOIN pg_catalog.pg_class c ON c.oid = p.polrelid
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      WHERE ${userNs}
        AND c.relpersistence <> 't'
      ORDER BY n.nspname, c.relname, p.polname`,
  );

  // 6. Constraints (PG 18 conenforced + contype = 'n' included)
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
    readonly cols: string | null;
    readonly ref_schema: string | null;
    readonly ref_table: string | null;
    readonly ref_cols: string | null;
    readonly condef: string;
  }>(
    `SELECT n.nspname,
            c.relname AS tablename,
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
            rn.nspname AS ref_schema,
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
       LEFT JOIN pg_catalog.pg_namespace rn ON rn.oid = rc.relnamespace
      WHERE ${userNs}
        AND c.relkind IN ('r', 'p')
        AND c.relpersistence <> 't'
        AND NOT c.relispartition
      ORDER BY n.nspname, c.relname, con.conname`,
  );

  // 7. Indexes (indisvalid AND indisready, key columns, access method, predicate)
  const indexesRes = await conn.query<{
    readonly nspname: string;
    readonly tablename: string;
    readonly indexname: string;
    readonly indisvalid: string;
    readonly indisready: string;
    readonly indisunique: string;
    readonly amname: string;
    readonly key_cols: string | null;
    readonly predicate: string | null;
    readonly indexdef: string;
  }>(
    `SELECT n.nspname,
            tc.relname AS tablename,
            ic.relname AS indexname,
            i.indisvalid::text AS indisvalid,
            i.indisready::text AS indisready,
            i.indisunique::text AS indisunique,
            am.amname,
            (
              SELECT pg_catalog.array_agg(COALESCE(a.attname, '') ORDER BY k.ord)::text
                FROM unnest(i.indkey::int2[]) WITH ORDINALITY AS k(attnum, ord)
                LEFT JOIN pg_catalog.pg_attribute a
                  ON a.attrelid = i.indrelid AND a.attnum = k.attnum AND k.attnum > 0
               WHERE k.ord <= i.indnkeyatts
            ) AS key_cols,
            pg_catalog.pg_get_expr(i.indpred, i.indrelid) AS predicate,
            pg_catalog.pg_get_indexdef(i.indexrelid) AS indexdef
       FROM pg_catalog.pg_index i
       JOIN pg_catalog.pg_class tc ON tc.oid = i.indrelid
       JOIN pg_catalog.pg_class ic ON ic.oid = i.indexrelid
       JOIN pg_catalog.pg_am am ON am.oid = ic.relam
       JOIN pg_catalog.pg_namespace n ON n.oid = tc.relnamespace
      WHERE ${userNs}
        AND tc.relpersistence <> 't'
        AND NOT tc.relispartition
      ORDER BY n.nspname, tc.relname, ic.relname`,
  );

  // 8. Non-internal triggers (timing / level / events decoded from tgtype)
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
            fn.nspname || '.' || p.proname AS func_name
       FROM pg_catalog.pg_trigger t
       JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
       JOIN pg_catalog.pg_proc p ON p.oid = t.tgfoid
       JOIN pg_catalog.pg_namespace fn ON fn.oid = p.pronamespace
      WHERE ${userNs}
        AND c.relpersistence <> 't'
        AND NOT t.tgisinternal
      ORDER BY n.nspname, c.relname, t.tgname`,
  );

  return {
    schemas: schemasRes.rows.map((s) => s.nspname),
    tables: tablesRes.rows.map((t) => ({
      schema: t.nspname,
      name: t.relname,
      owner: t.owner,
      rlsEnabled: parsePgBool(t.rls),
      rlsForced: parsePgBool(t.force_rls),
      hasPublicGrants: parsePgBool(t.has_public_grants),
      comment: t.comment,
      isPartitioned: t.relkind === "p",
    })),
    partitions: partitionsRes.rows.map((p) => ({
      schema: p.nspname,
      name: p.relname,
      parentSchema: p.parent_schema,
      parentName: p.parent_name,
      rlsEnabled: parsePgBool(p.rls),
      rlsForced: parsePgBool(p.force_rls),
      directAppGrants: parsePgTextArray(p.direct_grants),
    })),
    views: viewsRes.rows.map((v) => ({
      schema: v.nspname,
      name: v.relname,
      owner: v.owner,
      reloptions: parsePgTextArray(v.reloptions),
    })),
    matviews: matviewsRes.rows.map((m) => ({
      schema: m.nspname,
      name: m.relname,
      referencedTables: [...parsePgTextArray(m.ref_tables)].sort(),
    })),
    columns: colsRes.rows.map((c) => ({
      schema: c.nspname,
      table: c.tablename,
      name: c.attname,
      pgType: c.pg_type,
      notNull: parsePgBool(c.attnotnull),
      hasDefault: parsePgBool(c.atthasdef),
      generated: c.attgenerated !== "",
    })),
    policies: policiesRes.rows.map((p) => ({
      schema: p.nspname,
      table: p.tablename,
      name: p.polname,
      permissive: parsePgBool(p.polpermissive),
      command: mapPgPolicyCmd(p.polcmd),
      roles: parsePgTextArray(p.roles),
      qual: p.qual,
      withCheck: p.with_check,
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
      columns: parsePgTextArray(c.cols),
      refSchema: c.ref_schema,
      refTable: c.ref_table,
      refColumns: parsePgTextArray(c.ref_cols),
      definition: c.condef,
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
      predicate: i.predicate,
      definition: i.indexdef,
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
      };
    }),
  };
}
