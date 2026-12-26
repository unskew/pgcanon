/**
 * Core invariant: One-off `scaffoldGraph(driver)` source generator that
 * introspects an existing PostgreSQL 18+ database under `SET LOCAL search_path = pg_catalog`
 * and emits human-readable, editable TypeScript `defineGraph(...)` source code
 * (never runtime codegen or DDL migration generation).
 */

import type { PgConnection, PgDriver } from "@pgcanon/core";
import type { CatalogColumnInfo } from "@pgcanon/verify";
import { isSecurityInvokerView } from "@pgcanon/verify/internal";
import { introspectCatalog } from "./catalog-introspect.js";
import { defineGraph } from "./graph.js";
import type { ForeignKeyDeleteAction } from "./types/graph-types.js";

export interface ScaffoldGraphOptions {
  readonly schema?: string;
  readonly exportName?: string;
  readonly excludeTables?: readonly string[];
}

export interface ScaffoldGraphResult {
  readonly source: string;
  readonly tableNames: readonly string[];
  readonly viewNames: readonly string[];
  readonly functionNames: readonly string[];
}

function mapPgTypeToColBuilder(col: CatalogColumnInfo): string {
  const dt = col.pgType.toLowerCase();
  let builder: string;
  switch (dt) {
    case "uuid":
      builder = "col.uuid()";
      break;
    case "bigint":
    case "int8":
      builder = "col.bigint()";
      break;
    case "integer":
    case "int4":
      builder = "col.integer()";
      break;
    case "smallint":
    case "int2":
      builder = "col.smallint()";
      break;
    case "double precision":
    case "float8":
      builder = "col.doublePrecision()";
      break;
    case "boolean":
    case "bool":
      builder = "col.boolean()";
      break;
    case "timestamp with time zone":
    case "timestamptz":
      builder = "col.timestamptz()";
      break;
    case "date":
      builder = "col.date()";
      break;
    case "bytea":
      builder = "col.bytea()";
      break;
    case "interval":
      builder = "col.interval()";
      break;
    case "text[]":
    case "character varying[]":
      builder = "col.textArray()";
      break;
    case "uuid[]":
      builder = "col.uuidArray()";
      break;
    case "integer[]":
    case "int4[]":
      builder = "col.array(codecs.integer)";
      break;
    case "smallint[]":
    case "int2[]":
      builder = "col.array(codecs.smallint)";
      break;
    case "bigint[]":
    case "int8[]":
      builder = "col.array(codecs.bigint)";
      break;
    case "double precision[]":
    case "float8[]":
      builder = "col.array(codecs.doublePrecision)";
      break;
    case "date[]":
      builder = "col.array(codecs.date)";
      break;
    case "boolean[]":
    case "bool[]":
      builder = "col.array(codecs.boolean)";
      break;
    case "timestamp with time zone[]":
    case "timestamptz[]":
      builder = "col.array(codecs.timestamptz)";
      break;
    case "tstzrange":
      builder = "col.tstzrange()";
      break;
    case "jsonb":
      builder = "col.jsonb()";
      break;
    case "xid8":
      builder = "col.xid8()";
      break;
    case "tsvector":
      builder = "col.tsvector()";
      break;
    default:
      if (/^(?:numeric|decimal)(?:\s*\(\s*\d+(?:\s*,\s*\d+)?\s*\))?\[\]$/.test(dt)) {
        builder = "col.array(codecs.numeric)";
      } else if (dt.startsWith("numeric") || dt.startsWith("decimal")) {
        builder = "col.numeric()";
      } else {
        builder = "col.text()";
      }
      break;
  }

  if (!col.notNull) builder += ".nullable()";
  if (col.hasDefault) builder += ".default()";
  if (col.generated) builder += ".generated()";
  return builder;
}

function mapDeleteAction(code: string): ForeignKeyDeleteAction {
  switch (code) {
    case "c":
      return "CASCADE";
    case "r":
      return "RESTRICT";
    case "n":
      return "SET NULL";
    default:
      return "NO ACTION";
  }
}

function inferScopeSnippet(
  tableName: string,
  colNames: ReadonlySet<string>,
  pk: readonly string[],
): string {
  if (pk.includes("tenant_id") || colNames.has("tenant_id")) {
    return '{ kind: "tenant" }, // TODO: review sink/system/world scope classification';
  }
  if (tableName === "users") {
    return '{ kind: "principal", userKey: "id" },';
  }
  if (tableName === "tenants") {
    return '{ kind: "tenant", tenantKey: "id" },';
  }
  return '{ kind: "global", public: false }, // TODO: review principal/system/world scope classification';
}

function inferLifecycleSnippet(colNames: ReadonlySet<string>): string {
  if (colNames.has("archived_at")) {
    return '{ kind: "softArchivable", archivedAtColumn: "archived_at" },';
  }
  return '{ kind: "mutable" }, // TODO: review appendOnly / queue lifecycle';
}

function parseSearchPath(proconfig: readonly string[]): readonly string[] {
  const entry = proconfig.find((s) => s.startsWith("search_path="));
  if (entry === undefined) return ["pg_catalog", "app", "pg_temp"];
  return entry
    .slice("search_path=".length)
    .split(",")
    .map((s) => s.trim().replaceAll('"', ""))
    .filter((s) => s.length > 0);
}

/**
 * Introspects a live PostgreSQL 18+ database and emits readable, standalone
 * TypeScript `defineGraph(...)` source code for one-off adoption.
 */
export async function scaffoldGraph(
  clientOrPool: PgDriver | PgConnection,
  options?: ScaffoldGraphOptions,
): Promise<ScaffoldGraphResult> {
  const targetSchema = options?.schema ?? "public";
  const exportName = options?.exportName ?? "scaffoldedGraph";
  const exclude = new Set(options?.excludeTables ?? []);

  const snapshot = await introspectCatalog(clientOrPool, defineGraph({}));

  const colsByTable = new Map<string, CatalogColumnInfo[]>();
  for (const c of snapshot.columns) {
    if (c.schema !== targetSchema) continue;
    const arr = colsByTable.get(c.table) ?? [];
    arr.push(c);
    colsByTable.set(c.table, arr);
  }

  const pkByTable = new Map<string, readonly string[]>();
  for (const con of snapshot.constraints) {
    if (con.schema === targetSchema && con.type === "p") pkByTable.set(con.table, con.columns);
  }

  const tables = snapshot.tables.filter(
    (t) =>
      t.schema === targetSchema && !exclude.has(t.name) && (pkByTable.get(t.name)?.length ?? 0) > 0,
  );
  const tableSet = new Set(tables.map((t) => t.name));
  const usesCodecsImport = tables.some((t) =>
    (colsByTable.get(t.name) ?? []).some((c) => mapPgTypeToColBuilder(c).includes("codecs.")),
  );
  const importList = usesCodecsImport
    ? "codecs, col, defineGraph, defineTable"
    : "col, defineGraph, defineTable";

  const lines: string[] = [
    "// Generated one-off starter Graph by pgcanon scaffoldGraph().",
    "// Edit scopes, lifecycles, invariants, visibleTo, sensitive flags, and grants as domain truth.",
    `import { ${importList} } from "@pgcanon/kernel";`,
    "",
    `export const ${exportName} = defineGraph({`,
  ];

  for (const tbl of tables) {
    const cols = colsByTable.get(tbl.name) ?? [];
    const colNames = new Set(cols.map((c) => c.name));
    const pk = pkByTable.get(tbl.name) ?? [];
    const tableConstraints = snapshot.constraints.filter(
      (c) => c.schema === tbl.schema && c.table === tbl.name,
    );

    lines.push(`  ${tbl.name}: defineTable(${JSON.stringify(tbl.name)}, {`);
    if (tbl.schema !== "public") {
      lines.push(`    schema: ${JSON.stringify(tbl.schema)},`);
    }
    lines.push(`    scope: ${inferScopeSnippet(tbl.name, colNames, pk)}`);
    lines.push(`    lifecycle: ${inferLifecycleSnippet(colNames)}`);
    lines.push("    columns: {");
    for (const c of cols) {
      lines.push(`      ${c.name}: ${mapPgTypeToColBuilder(c)},`);
    }
    lines.push("    },");
    lines.push(`    primaryKey: ${JSON.stringify(pk)},`);

    const fks = tableConstraints.filter(
      (c) => c.type === "f" && c.refTable !== null && tableSet.has(c.refTable),
    );
    if (fks.length > 0) {
      lines.push("    foreignKeys: [");
      for (const fk of fks) {
        if (fk.refTable === null) continue;
        lines.push("      {");
        lines.push(`        name: ${JSON.stringify(fk.name)},`);
        lines.push(`        columns: ${JSON.stringify(fk.columns)},`);
        lines.push(`        referencesTable: ${JSON.stringify(fk.refTable)},`);
        lines.push(`        referencesColumns: ${JSON.stringify(fk.refColumns)},`);
        lines.push(`        onDelete: ${JSON.stringify(mapDeleteAction(fk.deleteAction))},`);
        lines.push("      },");
      }
      lines.push("    ],");
    }

    const uniques = tableConstraints.filter((c) => c.type === "u" && c.columns.length > 0);
    if (uniques.length > 0) {
      lines.push("    uniques: [");
      for (const uq of uniques) {
        const defPart = uq.deferrable
          ? `, deferrable: ${JSON.stringify(uq.initDeferred ? "DEFERRED" : "IMMEDIATE")}`
          : "";
        lines.push(
          `      { name: ${JSON.stringify(uq.name)}, columns: ${JSON.stringify(uq.columns)}${defPart} },`,
        );
      }
      lines.push("    ],");
    }

    const checks = tableConstraints.filter((c) => c.type === "c");
    if (checks.length > 0) {
      lines.push("    checks: [");
      for (const ch of checks) {
        lines.push(`      { name: ${JSON.stringify(ch.name)} },`);
      }
      lines.push("    ],");
    }

    lines.push("    grants: { app_web: { select: true } }, // TODO: tighten role grant matrix");
    lines.push("  }),");
  }

  lines.push("})");

  const views = snapshot.views.filter(
    (v) => v.schema === targetSchema && isSecurityInvokerView(v.reloptions),
  );
  if (views.length > 0) {
    lines.push("  .views([");
    for (const v of views) {
      lines.push(
        `    { schema: ${JSON.stringify(v.schema)}, name: ${JSON.stringify(v.name)}, owner: "migrator", securityInvoker: true, selectRoles: ["app_web"] },`,
      );
    }
    lines.push("  ])");
  }

  const appFunctions = snapshot.functions.filter((f) => f.schema === "app");
  if (appFunctions.length > 0) {
    lines.push("  .functions([");
    for (const fn of appFunctions) {
      const argTypes =
        fn.identityArgs.trim() === "" ? [] : fn.identityArgs.split(",").map((s) => s.trim());
      const sp = parseSearchPath(fn.proconfig);
      lines.push(
        `    { schema: ${JSON.stringify(fn.schema)}, name: ${JSON.stringify(fn.name)}, argTypes: ${JSON.stringify(argTypes)}, owner: ${JSON.stringify(fn.owner)} as never, securityDefiner: ${String(fn.securityDefiner)}, searchPath: ${JSON.stringify(sp)}, executeRoles: [] },`,
      );
    }
    lines.push("  ])");
  }

  lines.push(";");
  lines.push("");

  return {
    source: lines.join("\n"),
    tableNames: tables.map((t) => t.name),
    viewNames: views.map((v) => `${v.schema}.${v.name}`),
    functionNames: appFunctions.map((f) => `${f.schema}.${f.name}`),
  };
}
