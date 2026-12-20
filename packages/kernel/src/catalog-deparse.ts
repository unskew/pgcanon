/**
 * Core invariant: Independent PostgreSQL-deparsed reference builder for declared
 * `Graph` policies, `CHECK` constraints, and partial-index `WHERE` predicates.
 * Replays Graph expression strings onto rolled-back scratch tables (preferring
 * `pg_temp`, else a non-shadowing schema where the caller holds `CREATE`) and
 * reads PostgreSQL's own `pg_get_expr` / `pg_get_constraintdef` output so
 * `verifySchema` never trusts a self-snapshot.
 */

import { userSchemaPredicate } from "./catalog-queries-objects.js";
import {
  type CatalogPolicyInfo,
  type CatalogSnapshot,
  mapPgPolicyCmd,
  parsePgBool,
  parsePgTextArray,
  qualifiedName,
  quoteIdent,
} from "./catalog-types.js";
import type { PgConnection } from "./driver.js";
import type { AnyTableDef, Graph, PolicyDef } from "./types/graph-types.js";

export interface DeparsedCheckInfo {
  readonly schema: string;
  readonly table: string;
  readonly name: string;
  readonly definition: string;
}

export interface DeparsedIndexPredicateInfo {
  readonly schema: string;
  readonly table: string;
  readonly name: string;
  readonly predicate: string;
}

export interface DeparsedDeclaredDefinitions {
  /** Declared policies rendered by PostgreSQL's own deparser (`pg_get_expr`). */
  readonly policies: readonly CatalogPolicyInfo[];
  /** Declared CHECK expressions rendered by `pg_get_constraintdef`. */
  readonly checks: readonly DeparsedCheckInfo[];
  /** Declared partial-index WHERE predicates rendered by `pg_get_expr(indpred, indrelid)`. */
  readonly indexPredicates?: readonly DeparsedIndexPredicateInfo[];
  /** Per-object replay failures (declared expression rejected by PostgreSQL). */
  readonly failures: readonly { readonly object: string; readonly message: string }[];
  /** Non-null when no scratch location / replay could run at all (fail closed). */
  readonly unavailable: string | null;
}

export const SCRATCH_SAVEPOINT = "pgcanon_scratch";
const SCRATCH_ITEM_SAVEPOINT = "pgcanon_scratch_item";

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

function formatScratchPolicy(
  policy: PolicyDef,
  target: string,
  rewrite?: (expr: string) => string,
): string {
  const roles = policy.roles
    .map((r) => (r.toLowerCase() === "public" ? "PUBLIC" : quoteIdent(r)))
    .join(", ");
  let sql = `CREATE POLICY ${quoteIdent(policy.name)} ON ${target} AS ${
    policy.permissive ? "PERMISSIVE" : "RESTRICTIVE"
  } FOR ${policy.command} TO ${roles}`;
  if (policy.using !== undefined) {
    sql += ` USING (${rewrite !== undefined ? rewrite(policy.using) : policy.using})`;
  }
  if (policy.withCheck !== undefined) {
    sql += ` WITH CHECK (${rewrite !== undefined ? rewrite(policy.withCheck) : policy.withCheck})`;
  }
  return sql;
}

function escapeRegExp(s: string): string {
  return s.replaceAll(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function formatPgSimpleIdent(ident: string): string {
  return /^[a-z_][a-z0-9_]*$/.test(ident) ? ident : quoteIdent(ident);
}

function stripScratchQualifiers(
  expr: string | null,
  scratchTable?: string,
  originalTable?: string,
): string | null {
  if (expr === null) return null;
  let out = expr.replaceAll(/\bpg_temp_\d+\./g, "");
  if (scratchTable !== undefined && originalTable !== undefined && scratchTable !== originalTable) {
    const escaped = escapeRegExp(scratchTable);
    const replacement = formatPgSimpleIdent(originalTable);
    out = out.replaceAll(new RegExp(`(?:"${escaped}"|\\b${escaped})\\.`, "g"), `${replacement}.`);
  }
  return out;
}

function isIdentChar(ch: string | undefined): boolean {
  return ch !== undefined && /[A-Za-z0-9_$]/.test(ch);
}

function readSqlIdentAt(
  sql: string,
  pos: number,
): { readonly raw: string; readonly name: string; readonly end: number } | null {
  const ch = sql[pos];
  if (ch === '"') {
    let i = pos + 1;
    let name = "";
    while (i < sql.length) {
      if (sql[i] === '"') {
        if (sql[i + 1] === '"') {
          name += '"';
          i += 2;
          continue;
        }
        return { raw: sql.slice(pos, i + 1), name, end: i + 1 };
      }
      name += sql[i];
      i += 1;
    }
    return null;
  }
  if (ch !== undefined && /[A-Za-z_]/.test(ch)) {
    let i = pos + 1;
    while (isIdentChar(sql[i])) i += 1;
    const raw = sql.slice(pos, i);
    return { raw, name: raw.toLowerCase(), end: i };
  }
  return null;
}

function skipWs(sql: string, pos: number): number {
  let i = pos;
  while (i < sql.length && /\s/.test(sql[i] ?? "")) i += 1;
  return i;
}

const FROM_CLAUSE_KEYWORDS = new Set([
  "where",
  "on",
  "join",
  "inner",
  "left",
  "right",
  "full",
  "cross",
  "natural",
  "using",
  "group",
  "order",
  "having",
  "limit",
  "offset",
  "union",
  "intersect",
  "except",
  "window",
  "for",
]);

/**
 * Rewrites self-table qualifiers (`schema.table.col` and `table.col`) to the
 * uniquely prefixed scratch table when replaying inside `tbl.schema`. Skips
 * string literals, comments, and inner subqueries that self-join the live table
 * without an alias.
 */
function rewriteSelfQualifiers(sql: string, tbl: AnyTableDef, scratchTable: string): string {
  const schemaLower = tbl.schema.toLowerCase();
  const tableLower = tbl.name.toLowerCase();
  const qScratch = quoteIdent(scratchTable);
  const qSchemaScratch = `${quoteIdent(tbl.schema)}.${qScratch}`;

  let out = "";
  let i = 0;
  // Stack of paren levels: true means this paren level contains an unaliased FROM/JOIN of tbl.name.
  const shadowedStack: boolean[] = [false];
  const isShadowed = (): boolean => shadowedStack.some(Boolean);
  let lastWord = "";

  while (i < sql.length) {
    const ch = sql[i];
    // Single-quoted string literal
    if (ch === "'") {
      let j = i + 1;
      while (j < sql.length) {
        if (sql[j] === "'" && sql[j + 1] === "'") {
          j += 2;
          continue;
        }
        if (sql[j] === "'") {
          j += 1;
          break;
        }
        j += 1;
      }
      out += sql.slice(i, j);
      i = j;
      lastWord = "";
      continue;
    }
    // Line comment
    if (ch === "-" && sql[i + 1] === "-") {
      const nl = sql.indexOf("\n", i + 2);
      const end = nl === -1 ? sql.length : nl + 1;
      out += sql.slice(i, end);
      i = end;
      continue;
    }
    // Block comment
    if (ch === "/" && sql[i + 1] === "*") {
      const close = sql.indexOf("*/", i + 2);
      const end = close === -1 ? sql.length : close + 2;
      out += sql.slice(i, end);
      i = end;
      continue;
    }
    // Dollar-quoted literal ($tag$...$tag$)
    if (ch === "$") {
      const m = /^\$([A-Za-z_][A-Za-z0-9_]*)?\$/.exec(sql.slice(i));
      if (m !== null) {
        const tag = m[0];
        const close = sql.indexOf(tag, i + tag.length);
        const end = close === -1 ? sql.length : close + tag.length;
        out += sql.slice(i, end);
        i = end;
        lastWord = "";
        continue;
      }
    }
    if (ch === "(") {
      shadowedStack.push(false);
      out += ch;
      i += 1;
      lastWord = "";
      continue;
    }
    if (ch === ")") {
      if (shadowedStack.length > 1) shadowedStack.pop();
      out += ch;
      i += 1;
      lastWord = "";
      continue;
    }

    const id1 = readSqlIdentAt(sql, i);
    if (id1 !== null) {
      const prevChar = i > 0 ? sql[i - 1] : undefined;
      if (prevChar !== ".") {
        const ws1 = skipWs(sql, id1.end);
        // Track unaliased FROM/JOIN [schema.]table inside subqueries (self-joins).
        if (lastWord === "from" || lastWord === "join") {
          let targetId = id1;
          let afterTarget = ws1;
          if (id1.name === schemaLower && sql[ws1] === ".") {
            const id2 = readSqlIdentAt(sql, skipWs(sql, ws1 + 1));
            if (id2 !== null && id2.name === tableLower) {
              targetId = id2;
              afterTarget = skipWs(sql, id2.end);
            }
          }
          if (targetId.name === tableLower && shadowedStack.length > 1) {
            const nextId = readSqlIdentAt(sql, afterTarget);
            const hasAlias = nextId !== null && !FROM_CLAUSE_KEYWORDS.has(nextId.name);
            if (!hasAlias) {
              shadowedStack[shadowedStack.length - 1] = true;
            }
          }
          out += sql.slice(i, id1.end);
          i = id1.end;
          lastWord = id1.name;
          continue;
        }

        if (!isShadowed()) {
          // Match <schema>.<table>.<col>
          if (id1.name === schemaLower && sql[ws1] === ".") {
            const p2 = skipWs(sql, ws1 + 1);
            const id2 = readSqlIdentAt(sql, p2);
            if (id2 !== null && id2.name === tableLower) {
              const ws2 = skipWs(sql, id2.end);
              if (sql[ws2] === ".") {
                out += `${qSchemaScratch}.`;
                i = ws2 + 1;
                lastWord = "";
                continue;
              }
            }
          }
          // Match <table>.<col>
          if (id1.name === tableLower && sql[ws1] === ".") {
            out += `${qScratch}.`;
            i = ws1 + 1;
            lastWord = "";
            continue;
          }
        }
      }
      out += id1.raw;
      i = id1.end;
      lastWord = id1.name;
      continue;
    }

    if (!/\s/.test(ch ?? "")) {
      lastWord = "";
    }
    out += ch;
    i += 1;
  }
  return out;
}

function makeScratchTableName(tblName: string, idx: number, hex: string): string {
  const prefix = `__pgcanon_dp_${hex}_${idx}_`;
  return `${prefix}${tblName}`.slice(0, 63);
}

function makeScratchIndexName(tblIdx: number, itemIdx: number, hex: string): string {
  return `__pgcanon_ix_${hex}_${tblIdx}_${itemIdx}`.slice(0, 63);
}

interface ScratchPlan {
  readonly tbl: AnyTableDef;
  readonly scratchSchema: string;
  readonly scratchTable: string;
  readonly createTable: string;
  readonly items: readonly { readonly object: string; readonly sql: string }[];
  readonly scratchIndexToName: ReadonlyMap<string, string>;
}

interface ScratchDeparseOutput {
  readonly policies: CatalogPolicyInfo[];
  readonly checks: DeparsedCheckInfo[];
  readonly indexPredicates: DeparsedIndexPredicateInfo[];
}

async function readScratchDefinitions(
  conn: PgConnection,
  plan: ScratchPlan,
  graph: Graph,
): Promise<ScratchDeparseOutput> {
  const target = `${quoteIdent(plan.scratchSchema)}.${quoteIdent(plan.scratchTable)}`;
  const polRes = await conn.query<{
    readonly polname: string;
    readonly polpermissive: string;
    readonly polcmd: string;
    readonly qual: string | null;
    readonly with_check: string | null;
  }>(
    `SELECT p.polname,
            p.polpermissive::text AS polpermissive,
            p.polcmd::text AS polcmd,
            pg_catalog.pg_get_expr(p.polqual, p.polrelid) AS qual,
            pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid) AS with_check
       FROM pg_catalog.pg_policy p
      WHERE p.polrelid = pg_catalog.to_regclass($1::text)
      ORDER BY p.polname`,
    [target],
  );
  const conRes = await conn.query<{ readonly conname: string; readonly condef: string }>(
    `SELECT con.conname, pg_catalog.pg_get_constraintdef(con.oid) AS condef
       FROM pg_catalog.pg_constraint con
      WHERE con.conrelid = pg_catalog.to_regclass($1::text)
        AND con.contype = 'c'
      ORDER BY con.conname`,
    [target],
  );
  const idxRes = await conn.query<{
    readonly indexname: string;
    readonly predicate: string | null;
  }>(
    `SELECT ic.relname AS indexname,
            pg_catalog.pg_get_expr(i.indpred, i.indrelid) AS predicate
       FROM pg_catalog.pg_index i
       JOIN pg_catalog.pg_class ic ON ic.oid = i.indexrelid
      WHERE i.indrelid = pg_catalog.to_regclass($1::text)
        AND i.indpred IS NOT NULL
      ORDER BY ic.relname`,
    [target],
  );
  const declared = new Map(
    graph.spec.policies.filter((p) => p.table === plan.tbl.name).map((p) => [p.name, p]),
  );
  const indexPredicates: DeparsedIndexPredicateInfo[] = [];
  for (const ix of idxRes.rows) {
    const declaredName = plan.scratchIndexToName.get(ix.indexname);
    if (declaredName === undefined || ix.predicate === null) continue;
    indexPredicates.push({
      schema: plan.tbl.schema,
      table: plan.tbl.name,
      name: declaredName,
      predicate:
        stripScratchQualifiers(ix.predicate, plan.scratchTable, plan.tbl.name) ?? ix.predicate,
    });
  }
  return {
    policies: polRes.rows.map((p) => ({
      schema: plan.tbl.schema,
      table: plan.tbl.name,
      name: p.polname,
      permissive: parsePgBool(p.polpermissive),
      command: mapPgPolicyCmd(p.polcmd),
      roles: [...(declared.get(p.polname)?.roles ?? [])].sort(),
      qual: stripScratchQualifiers(p.qual, plan.scratchTable, plan.tbl.name),
      withCheck: stripScratchQualifiers(p.with_check, plan.scratchTable, plan.tbl.name),
    })),
    checks: conRes.rows.map((c) => ({
      schema: plan.tbl.schema,
      table: plan.tbl.name,
      name: c.conname,
      definition: stripScratchQualifiers(c.condef, plan.scratchTable, plan.tbl.name) ?? c.condef,
    })),
    indexPredicates,
  };
}

async function replayScratchPlan(
  conn: PgConnection,
  plan: ScratchPlan,
  graph: Graph,
  createSearchPath: string,
  failures: { object: string; message: string }[],
): Promise<ScratchDeparseOutput> {
  const setCreatePath = `SET LOCAL search_path = ${createSearchPath}`;
  const setReadPath = "SET LOCAL search_path = pg_catalog";

  // Fast path: one simple-protocol batch per table.
  await conn.query(`SAVEPOINT ${SCRATCH_SAVEPOINT}`);
  try {
    await conn.query(
      [setCreatePath, plan.createTable, ...plan.items.map((i) => i.sql), setReadPath].join(";\n"),
    );
    const out = await readScratchDefinitions(conn, plan, graph);
    await conn.query(
      `ROLLBACK TO SAVEPOINT ${SCRATCH_SAVEPOINT}; RELEASE SAVEPOINT ${SCRATCH_SAVEPOINT}`,
    );
    return out;
  } catch {
    await conn.query(`ROLLBACK TO SAVEPOINT ${SCRATCH_SAVEPOINT}`);
  }

  // Slow path: isolate each declared object to pinpoint the rejected expression(s).
  try {
    await conn.query(`${setCreatePath};\n${plan.createTable}`);
  } catch (err) {
    await conn.query(
      `ROLLBACK TO SAVEPOINT ${SCRATCH_SAVEPOINT}; RELEASE SAVEPOINT ${SCRATCH_SAVEPOINT}`,
    );
    for (const item of plan.items) {
      failures.push({
        object: item.object,
        message: `scratch copy of ${plan.tbl.schema}.${plan.tbl.name} could not be created: ${errorMessage(err)}`,
      });
    }
    return { policies: [], checks: [], indexPredicates: [] };
  }
  for (const item of plan.items) {
    await conn.query(`SAVEPOINT ${SCRATCH_ITEM_SAVEPOINT}`);
    try {
      await conn.query(item.sql);
      await conn.query(`RELEASE SAVEPOINT ${SCRATCH_ITEM_SAVEPOINT}`);
    } catch (err) {
      await conn.query(
        `ROLLBACK TO SAVEPOINT ${SCRATCH_ITEM_SAVEPOINT}; RELEASE SAVEPOINT ${SCRATCH_ITEM_SAVEPOINT}`,
      );
      failures.push({ object: item.object, message: errorMessage(err) });
    }
  }
  await conn.query(setReadPath);
  const out = await readScratchDefinitions(conn, plan, graph);
  await conn.query(
    `ROLLBACK TO SAVEPOINT ${SCRATCH_SAVEPOINT}; RELEASE SAVEPOINT ${SCRATCH_SAVEPOINT}`,
  );
  return out;
}

export async function deparseOnConn(
  conn: PgConnection,
  graph: Graph,
  snapshot: CatalogSnapshot,
): Promise<DeparsedDeclaredDefinitions> {
  const liveTables = new Set(snapshot.tables.map((t) => qualifiedName(t.schema, t.name)));
  const colsByTable = new Map<string, string[]>();
  for (const c of snapshot.columns) {
    const key = qualifiedName(c.schema, c.table);
    const list = colsByTable.get(key) ?? [];
    list.push(`${quoteIdent(c.name)} ${c.pgType}`);
    colsByTable.set(key, list);
  }

  const targets = Object.values(graph.tables).filter((tbl) => {
    if (!liveTables.has(qualifiedName(tbl.schema, tbl.name))) return false;
    return (
      graph.spec.policies.some((p) => p.table === tbl.name) ||
      tbl.checks.some((c) => c.expression !== undefined) ||
      tbl.indexes.some((idx) => idx.where !== undefined)
    );
  });
  if (targets.length === 0) {
    return { policies: [], checks: [], indexPredicates: [], failures: [], unavailable: null };
  }

  // Scratch-location capability probe (pg_temp preferred; else a CREATE-able schema).
  const capRes = await conn.query<{
    readonly can_temp: string;
    readonly create_schemas: string | null;
  }>(
    `SELECT pg_catalog.has_database_privilege(pg_catalog.current_database(), 'TEMP')::text AS can_temp,
            (SELECT pg_catalog.array_agg(n.nspname ORDER BY n.nspname)::text
               FROM pg_catalog.pg_namespace n
              WHERE ${userSchemaPredicate("n")}
                AND pg_catalog.has_schema_privilege(n.oid, 'CREATE')) AS create_schemas`,
  );
  const cap = capRes.rows[0];
  const canTemp = cap !== undefined && parsePgBool(cap.can_temp);
  const createSchemas = parsePgTextArray(cap?.create_schemas ?? null);
  const tableSchemas = [...new Set(Object.values(graph.tables).map((t) => t.schema))];

  const takenRes = await conn.query<{ readonly nspname: string; readonly relname: string }>(
    `SELECT CASE WHEN c.relnamespace = pg_catalog.pg_my_temp_schema() THEN 'pg_temp' ELSE n.nspname END AS nspname,
            c.relname
       FROM pg_catalog.pg_class c
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      WHERE c.relname = ANY($1::text[])`,
    [targets.map((t) => t.name)],
  );
  const taken = new Set(takenRes.rows.map((r) => qualifiedName(r.nspname, r.relname)));

  const pickScratch = (
    tbl: AnyTableDef,
    idx: number,
    fallbackHex: string,
  ): { readonly scratchSchema: string; readonly scratchTable: string } | undefined => {
    if (canTemp && !taken.has(qualifiedName("pg_temp", tbl.name))) {
      return { scratchSchema: "pg_temp", scratchTable: tbl.name };
    }
    const ownIdx = tableSchemas.indexOf(tbl.schema);
    const otherSchema = createSchemas.find((s) => {
      if (s === tbl.schema || taken.has(qualifiedName(s, tbl.name))) return false;
      const sIdx = tableSchemas.indexOf(s);
      // Never shadow: the scratch schema must not precede the table's schema in the replay search_path.
      return sIdx === -1 || sIdx > ownIdx;
    });
    if (otherSchema !== undefined) {
      return { scratchSchema: otherSchema, scratchTable: tbl.name };
    }
    if (createSchemas.includes(tbl.schema)) {
      return {
        scratchSchema: tbl.schema,
        scratchTable: makeScratchTableName(tbl.name, idx, fallbackHex),
      };
    }
    return undefined;
  };

  const randomBytes = new Uint8Array(4);
  globalThis.crypto.getRandomValues(randomBytes);
  const fallbackHex = Array.from(randomBytes, (b) => b.toString(16).padStart(2, "0")).join("");

  const createSearchPath = [...tableSchemas.map(quoteIdent), "pg_temp"].join(", ");
  const policies: CatalogPolicyInfo[] = [];
  const checks: DeparsedCheckInfo[] = [];
  const indexPredicates: DeparsedIndexPredicateInfo[] = [];
  const failures: { object: string; message: string }[] = [];

  for (let i = 0; i < targets.length; i += 1) {
    const tbl = targets[i];
    if (tbl === undefined) continue;
    const picked = pickScratch(tbl, i, fallbackHex);
    if (picked === undefined) {
      return {
        policies: [],
        checks: [],
        indexPredicates: [],
        failures: [],
        unavailable: `no scratch location for ${tbl.schema}.${tbl.name}: current_user lacks TEMP on the database and CREATE on any writable schema`,
      };
    }
    const { scratchSchema, scratchTable } = picked;
    const target = `${quoteIdent(scratchSchema)}.${quoteIdent(scratchTable)}`;
    const rewrite =
      scratchTable !== tbl.name
        ? (expr: string): string => rewriteSelfQualifiers(expr, tbl, scratchTable)
        : undefined;
    const cols = colsByTable.get(qualifiedName(tbl.schema, tbl.name)) ?? [];
    const scratchIndexToName = new Map<string, string>();
    const items: { readonly object: string; readonly sql: string }[] = [
      ...graph.spec.policies
        .filter((p) => p.table === tbl.name)
        .map((p) => ({
          object: `policy:${tbl.name}.${p.name}`,
          sql: formatScratchPolicy(p, target, rewrite),
        })),
      ...tbl.checks.flatMap((c) =>
        c.expression === undefined
          ? []
          : [
              {
                object: `constraint:${tbl.name}.${c.name}`,
                sql: `ALTER TABLE ${target} ADD CONSTRAINT ${quoteIdent(c.name)} CHECK (${rewrite !== undefined ? rewrite(c.expression) : c.expression})`,
              },
            ],
      ),
    ];
    for (const idx of tbl.indexes) {
      if (idx.where === undefined) continue;
      const scratchIdx = makeScratchIndexName(i, items.length, fallbackHex);
      scratchIndexToName.set(scratchIdx, idx.name);
      items.push({
        object: `index:${tbl.name}.${idx.name}`,
        sql: `CREATE INDEX ${quoteIdent(scratchIdx)} ON ${target} USING btree ((true)) WHERE (${rewrite !== undefined ? rewrite(idx.where) : idx.where})`,
      });
    }
    const out = await replayScratchPlan(
      conn,
      {
        tbl,
        scratchSchema,
        scratchTable,
        createTable: `CREATE TABLE ${target} (${cols.join(", ")})`,
        items,
        scratchIndexToName,
      },
      graph,
      createSearchPath,
      failures,
    );
    policies.push(...out.policies);
    checks.push(...out.checks);
    indexPredicates.push(...out.indexPredicates);
  }
  return { policies, checks, indexPredicates, failures, unavailable: null };
}
