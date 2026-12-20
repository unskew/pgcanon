/**
 * Core invariant: Pure, I/O-free multi-CTE SQL compiler and fail-closed
 * analysis engine. Extracts table reads/writes, `RETURNING`, `ON CONFLICT DO UPDATE`,
 * and row locks either directly from an optional `libpg_query`-compatible PG AST
 * (`options.sqlParser`) or from the zero-dependency SQL lexer/scanner fallback,
 * banning `appendOnly` mutations/locks, `sink` `RETURNING`, DML in `finalSelectSql`,
 * sibling-CTE read-after-write, unconsumed lock CTEs, and out-of-range placeholders.
 */

import { PgCanonInvariantError } from "@pgcanon/core";
import { getTableOrThrow, isAppendOnlyTable } from "./compile-locks.js";
import { AliasRegistry, opComment, ParamCollector } from "./format-sql.js";
import {
  lexSqlSegments,
  mapSqlCodeSegments,
  type PgQueryParseResult,
  type PgQueryParserPort,
  stripSqlLiterals,
} from "./sql-fragment-check.js";
import type { AnyTableDef, Graph } from "./types/graph-types.js";
import type { CompiledSqlQuery } from "./types/projection-types.js";
import type { CteStageSpec } from "./types/transition-types.js";

export interface CompileCteOptions {
  /** Optional `libpg_query`-compatible parser for authoritative PG AST extraction. */
  readonly sqlParser?: PgQueryParserPort | undefined;
}

export interface CompiledCteStatementResult extends CompiledSqlQuery {
  /** Deduplicated graph table names written by any CTE stage (declared or extracted from SQL). */
  readonly writtenTables: readonly string[];
}

const CTE_TOKEN_RE = /[a-z_][a-z0-9_$]*|[(),;.]|[^\s(),;.]+/gi;
const CTE_IDENT_RE = /^[a-z_][a-z0-9_$]*$/i;
const SQL_CLAUSE_STOPWORDS = new Set([
  "as",
  "where",
  "join",
  "inner",
  "left",
  "right",
  "full",
  "cross",
  "natural",
  "on",
  "using",
  "set",
  "values",
  "select",
  "order",
  "group",
  "having",
  "limit",
  "offset",
  "fetch",
  "for",
  "union",
  "intersect",
  "except",
  "returning",
  "when",
  "window",
  "only",
]);

const ALLOWED_CTE_ROOT_STMTS = new Set([
  "SelectStmt",
  "InsertStmt",
  "UpdateStmt",
  "DeleteStmt",
  "MergeStmt",
]);

interface CteWriteTarget {
  readonly table: AnyTableDef;
  readonly op: "insert" | "update" | "delete" | "merge";
}

interface CteSqlAnalysis {
  readonly stripped: string;
  readonly writes: readonly CteWriteTarget[];
  readonly reads: ReadonlySet<string>;
  readonly lockedTables: ReadonlySet<string>;
  readonly referencedCtes: ReadonlySet<string>;
  readonly hasReturning: boolean;
  readonly onConflictDoUpdate: boolean;
  readonly hasRowLock: boolean;
}

function findGraphTable(
  graph: Graph,
  schema: string | undefined,
  name: string,
  knownCtes: ReadonlySet<string>,
  isWriteTarget: boolean,
): AnyTableDef | null {
  const lowerName = name.toLowerCase();
  if (schema !== undefined && schema !== "") {
    const lowerSchema = schema.toLowerCase();
    for (const t of Object.values(graph.tables)) {
      if (t.schema.toLowerCase() === lowerSchema && t.name.toLowerCase() === lowerName) return t;
    }
    return null;
  }
  if (!isWriteTarget && knownCtes.has(lowerName)) return null;
  for (const t of Object.values(graph.tables)) {
    if (t.name.toLowerCase() === lowerName) return t;
  }
  return null;
}

// ---------------------------------------------------------------------------
// Zero-dependency token-based analyzer (default fallback when no sqlParser)
// ---------------------------------------------------------------------------

function resolveGraphTableRef(
  graph: Graph,
  tokens: readonly string[],
  startIdx: number,
  knownCtes: ReadonlySet<string>,
  isWriteTarget: boolean,
): {
  readonly table: AnyTableDef | null;
  readonly nextIdx: number;
  readonly alias: string | null;
  readonly cteRef: string | null;
} {
  let idx = startIdx;
  if (tokens[idx]?.toLowerCase() === "only") idx += 1;
  const first = tokens[idx];
  if (first === undefined || !CTE_IDENT_RE.test(first)) {
    return { table: null, nextIdx: idx, alias: null, cteRef: null };
  }
  let schema: string | undefined;
  let name: string;
  if (
    tokens[idx + 1] === "." &&
    tokens[idx + 2] !== undefined &&
    CTE_IDENT_RE.test(tokens[idx + 2] ?? "")
  ) {
    schema = first.toLowerCase();
    name = (tokens[idx + 2] ?? "").toLowerCase();
    idx += 3;
  } else {
    name = first.toLowerCase();
    idx += 1;
  }

  const cteRef = !isWriteTarget && schema === undefined && knownCtes.has(name) ? name : null;
  const table = findGraphTable(graph, schema, name, knownCtes, isWriteTarget);

  let alias: string | null = null;
  const maybeAs = tokens[idx]?.toLowerCase();
  if (maybeAs === "as") {
    const nextAlias = tokens[idx + 1];
    if (nextAlias !== undefined && CTE_IDENT_RE.test(nextAlias)) {
      alias = nextAlias.toLowerCase();
      idx += 2;
    }
  } else if (
    maybeAs !== undefined &&
    CTE_IDENT_RE.test(maybeAs) &&
    !SQL_CLAUSE_STOPWORDS.has(maybeAs)
  ) {
    alias = maybeAs;
    idx += 1;
  }
  return { table, nextIdx: idx, alias, cteRef };
}

function analyzeCteSqlTokens(
  graph: Graph,
  stripped: string,
  precedingCtes: ReadonlySet<string>,
  label: string,
): CteSqlAnalysis {
  const tokens = [...stripped.matchAll(CTE_TOKEN_RE)].map((m) => m[0]);
  if (tokens.includes(";")) {
    throw new PgCanonInvariantError(
      "PGCANON_SQL_FRAGMENT_MULTI_STMT",
      `Statement terminator ';' is forbidden inside CTE SQL "${label}"`,
    );
  }

  // Track stage-local CTE aliases (`WITH local_name AS (...)`) so they are not misread as base tables.
  const knownCtes = new Set(precedingCtes);
  for (let i = 0; i + 2 < tokens.length; i += 1) {
    const name = tokens[i];
    if (
      name !== undefined &&
      CTE_IDENT_RE.test(name) &&
      tokens[i + 1]?.toLowerCase() === "as" &&
      tokens[i + 2] === "("
    ) {
      knownCtes.add(name.toLowerCase());
    }
  }

  const writes: CteWriteTarget[] = [];
  const reads = new Set<string>();
  const referencedCtes = new Set<string>();
  const aliasToTable = new Map<string, string>();
  const lockedAliases = new Set<string>();
  let hasReturning = false;
  let onConflictDoUpdate = false;
  let hasRowLock = false;
  let hasLockOf = false;

  const recordRead = (ref: ReturnType<typeof resolveGraphTableRef>): void => {
    if (ref.cteRef !== null) referencedCtes.add(ref.cteRef);
    if (ref.table !== null) {
      reads.add(ref.table.name);
      aliasToTable.set(ref.table.name.toLowerCase(), ref.table.name);
      if (ref.alias !== null) aliasToTable.set(ref.alias, ref.table.name);
    }
  };

  for (let i = 0; i < tokens.length; i += 1) {
    const lower = tokens[i]?.toLowerCase() ?? "";
    const prev = tokens[i - 1]?.toLowerCase() ?? "";
    const next = tokens[i + 1]?.toLowerCase() ?? "";
    const next2 = tokens[i + 2]?.toLowerCase() ?? "";
    const next3 = tokens[i + 3]?.toLowerCase() ?? "";

    if (lower === "returning") {
      hasReturning = true;
      continue;
    }
    if (lower === "insert" && next === "into") {
      const ref = resolveGraphTableRef(graph, tokens, i + 2, knownCtes, true);
      if (ref.table !== null) writes.push({ table: ref.table, op: "insert" });
      i = Math.max(i, ref.nextIdx - 1);
      continue;
    }
    if (lower === "delete" && next === "from") {
      const ref = resolveGraphTableRef(graph, tokens, i + 2, knownCtes, true);
      if (ref.table !== null) writes.push({ table: ref.table, op: "delete" });
      i = Math.max(i, ref.nextIdx - 1);
      continue;
    }
    if (lower === "merge" && next === "into") {
      const ref = resolveGraphTableRef(graph, tokens, i + 2, knownCtes, true);
      if (ref.table !== null) writes.push({ table: ref.table, op: "merge" });
      i = Math.max(i, ref.nextIdx - 1);
      continue;
    }
    if (lower === "update") {
      if (prev === "do") {
        onConflictDoUpdate = true;
        continue;
      }
      if (prev === "for" || prev === "key") {
        hasRowLock = true;
        continue;
      }
      if (next === "set" || next === "of" || next === ")" || next === "") continue;
      const ref = resolveGraphTableRef(graph, tokens, i + 1, knownCtes, true);
      if (ref.table !== null) writes.push({ table: ref.table, op: "update" });
      i = Math.max(i, ref.nextIdx - 1);
      continue;
    }
    if (lower === "for") {
      let lockEnd = -1;
      if (next === "share" || next === "update") lockEnd = i + 2;
      else if (next === "key" && next2 === "share") lockEnd = i + 3;
      else if (next === "no" && next2 === "key" && next3 === "update") lockEnd = i + 4;
      if (lockEnd !== -1) {
        hasRowLock = true;
        if (tokens[lockEnd]?.toLowerCase() === "of") {
          hasLockOf = true;
          let j = lockEnd + 1;
          while (j < tokens.length) {
            const ident = tokens[j];
            if (ident === undefined || !CTE_IDENT_RE.test(ident)) break;
            lockedAliases.add(ident.toLowerCase());
            j += 1;
            if (tokens[j] === ",") j += 1;
            else break;
          }
        }
      }
      continue;
    }
    if (lower === "from" || lower === "join" || lower === "using") {
      const ref = resolveGraphTableRef(graph, tokens, i + 1, knownCtes, false);
      recordRead(ref);
      let cursor = ref.nextIdx;
      while (lower === "from" && tokens[cursor] === ",") {
        const more = resolveGraphTableRef(graph, tokens, cursor + 1, knownCtes, false);
        recordRead(more);
        if (more.nextIdx <= cursor + 1) break;
        cursor = more.nextIdx;
      }
      i = Math.max(i, cursor - 1);
    }
  }

  const lockedTables = new Set<string>();
  if (hasRowLock) {
    if (hasLockOf) {
      for (const a of lockedAliases) {
        const tblName = aliasToTable.get(a);
        if (tblName !== undefined) lockedTables.add(tblName);
      }
    } else {
      for (const r of reads) lockedTables.add(r);
    }
  }

  return {
    stripped,
    writes,
    reads,
    lockedTables,
    referencedCtes,
    hasReturning,
    onConflictDoUpdate,
    hasRowLock,
  };
}

// ---------------------------------------------------------------------------
// Optional `libpg_query` AST analyzer (authoritative PG raw_parser tree)
// ---------------------------------------------------------------------------

function asRecord(val: unknown): Readonly<Record<string, unknown>> | undefined {
  return typeof val === "object" && val !== null && !Array.isArray(val)
    ? (val as Readonly<Record<string, unknown>>)
    : undefined;
}

function parseCteWithPort(
  parser: PgQueryParserPort,
  sql: string,
  label: string,
): PgQueryParseResult {
  let raw: PgQueryParseResult | Promise<PgQueryParseResult>;
  try {
    raw = parser.parseSync !== undefined ? parser.parseSync(sql) : parser.parse(sql);
  } catch (error) {
    throw new PgCanonInvariantError(
      "PGCANON_SQL_FRAGMENT_PARSE_ERROR",
      `libpg_query rejected CTE SQL "${label}": ${error instanceof Error ? error.message : String(error)}`,
      { cause: error },
    );
  }
  if (typeof (raw as PromiseLike<unknown>)?.then === "function") {
    throw new PgCanonInvariantError(
      "PGCANON_CTE_PARSER_ASYNC",
      `compileCteStatement is synchronous and requires sqlParser.parseSync() or a synchronous parse() implementation (CTE "${label}")`,
    );
  }
  return raw as PgQueryParseResult;
}

function analyzeCteSqlWithParser(
  graph: Graph,
  sql: string,
  stripped: string,
  precedingCtes: ReadonlySet<string>,
  parser: PgQueryParserPort,
  label: string,
): CteSqlAnalysis {
  if (stripped.includes(";")) {
    throw new PgCanonInvariantError(
      "PGCANON_SQL_FRAGMENT_MULTI_STMT",
      `Statement terminator ';' is forbidden inside CTE SQL "${label}"`,
    );
  }
  const parsed = parseCteWithPort(parser, sql, label);
  const stmts = parsed.stmts ?? [];
  if (stmts.length !== 1) {
    throw new PgCanonInvariantError(
      "PGCANON_SQL_FRAGMENT_MULTI_STMT",
      `Expected exactly 1 parsed statement for CTE SQL "${label}", got ${stmts.length}`,
    );
  }
  const rootStmt = asRecord(stmts[0]?.stmt);
  const rootKeys = rootStmt !== undefined ? Object.keys(rootStmt) : [];
  const rootKey = rootKeys.length === 1 ? rootKeys[0] : undefined;
  if (rootStmt === undefined || rootKey === undefined || !ALLOWED_CTE_ROOT_STMTS.has(rootKey)) {
    throw new PgCanonInvariantError(
      "PGCANON_SQL_FRAGMENT_DISALLOWED_KEYWORD",
      `CTE SQL "${label}" must be a SELECT/INSERT/UPDATE/DELETE/MERGE statement, got "${rootKey ?? "unknown"}"`,
    );
  }

  const writes: CteWriteTarget[] = [];
  const reads = new Set<string>();
  const lockedTables = new Set<string>();
  const referencedCtes = new Set<string>();
  let hasReturning = false;
  let onConflictDoUpdate = false;
  let hasRowLock = false;

  const visitRangeVar = (
    rv: Readonly<Record<string, unknown>>,
    knownCtes: ReadonlySet<string>,
    isWriteTarget: boolean,
    localAliases?: Map<string, string>,
    localReads?: Set<string>,
  ): void => {
    const relname = rv["relname"];
    if (typeof relname !== "string" || relname === "") return;
    const schemaname = typeof rv["schemaname"] === "string" ? rv["schemaname"] : undefined;
    const aliasObj = asRecord(rv["alias"]);
    const alias = typeof aliasObj?.["aliasname"] === "string" ? aliasObj["aliasname"] : undefined;
    const tbl = findGraphTable(graph, schemaname, relname, knownCtes, isWriteTarget);
    if (isWriteTarget) return;
    if (schemaname === undefined && knownCtes.has(relname.toLowerCase())) {
      referencedCtes.add(relname.toLowerCase());
      return;
    }
    if (tbl !== null) {
      reads.add(tbl.name);
      localReads?.add(tbl.name);
      localAliases?.set(tbl.name.toLowerCase(), tbl.name);
      localAliases?.set(relname.toLowerCase(), tbl.name);
      if (alias !== undefined) localAliases?.set(alias.toLowerCase(), tbl.name);
    }
  };

  const recordWrite = (
    rv: Readonly<Record<string, unknown>> | undefined,
    op: CteWriteTarget["op"],
    knownCtes: ReadonlySet<string>,
  ): void => {
    if (rv === undefined) return;
    const relname = rv["relname"];
    if (typeof relname !== "string" || relname === "") return;
    const schemaname = typeof rv["schemaname"] === "string" ? rv["schemaname"] : undefined;
    const tbl = findGraphTable(graph, schemaname, relname, knownCtes, true);
    if (tbl !== null) writes.push({ table: tbl, op });
  };

  const visitWithClause = (
    withClause: unknown,
    outerCtes: ReadonlySet<string>,
  ): ReadonlySet<string> => {
    const wc = asRecord(withClause);
    const cteArr = wc?.["ctes"];
    if (!Array.isArray(cteArr)) return outerCtes;
    const extended = new Set(outerCtes);
    const isRecursive = wc?.["recursive"] === true;
    if (isRecursive) {
      for (const entry of cteArr) {
        const cte = asRecord(asRecord(entry)?.["CommonTableExpr"]) ?? asRecord(entry);
        if (typeof cte?.["ctename"] === "string") extended.add(cte["ctename"].toLowerCase());
      }
    }
    for (const entry of cteArr) {
      const cte = asRecord(asRecord(entry)?.["CommonTableExpr"]) ?? asRecord(entry);
      if (cte === undefined) continue;
      if (cte["ctequery"] !== undefined) visitNode(cte["ctequery"], extended);
      if (typeof cte["ctename"] === "string") extended.add(cte["ctename"].toLowerCase());
    }
    return extended;
  };

  const visitFromNode = (
    node: unknown,
    knownCtes: ReadonlySet<string>,
    localAliases: Map<string, string>,
    localReads: Set<string>,
  ): void => {
    if (Array.isArray(node)) {
      for (const item of node) visitFromNode(item, knownCtes, localAliases, localReads);
      return;
    }
    const obj = asRecord(node);
    if (obj === undefined) return;
    if (obj["RangeVar"] !== undefined) {
      const rv = asRecord(obj["RangeVar"]);
      if (rv !== undefined) visitRangeVar(rv, knownCtes, false, localAliases, localReads);
      return;
    }
    if (obj["JoinExpr"] !== undefined) {
      const j = asRecord(obj["JoinExpr"]);
      if (j !== undefined) {
        visitFromNode(j["larg"], knownCtes, localAliases, localReads);
        visitFromNode(j["rarg"], knownCtes, localAliases, localReads);
        visitNode(j["quals"], knownCtes);
      }
      return;
    }
    if (obj["RangeSubselect"] !== undefined) {
      const sub = asRecord(obj["RangeSubselect"]);
      if (sub !== undefined) visitNode(sub["subquery"], knownCtes);
      return;
    }
    visitNode(obj, knownCtes);
  };

  const visitNode = (node: unknown, knownCtes: ReadonlySet<string>): void => {
    if (Array.isArray(node)) {
      for (const item of node) visitNode(item, knownCtes);
      return;
    }
    const obj = asRecord(node);
    if (obj === undefined) return;

    if (obj["InsertStmt"] !== undefined) {
      const ins = asRecord(obj["InsertStmt"]);
      if (ins === undefined) return;
      const innerCtes = visitWithClause(ins["withClause"], knownCtes);
      recordWrite(asRecord(ins["relation"]), "insert", innerCtes);
      if (Array.isArray(ins["returningList"]) && ins["returningList"].length > 0) {
        hasReturning = true;
      }
      const conflict = asRecord(ins["onConflictClause"]);
      if (conflict?.["action"] === "ONCONFLICT_UPDATE") onConflictDoUpdate = true;
      visitNode(ins["selectStmt"], innerCtes);
      visitNode(ins["returningList"], innerCtes);
      visitNode(ins["onConflictClause"], innerCtes);
      return;
    }

    if (obj["UpdateStmt"] !== undefined) {
      const upd = asRecord(obj["UpdateStmt"]);
      if (upd === undefined) return;
      const innerCtes = visitWithClause(upd["withClause"], knownCtes);
      recordWrite(asRecord(upd["relation"]), "update", innerCtes);
      if (Array.isArray(upd["returningList"]) && upd["returningList"].length > 0) {
        hasReturning = true;
      }
      visitFromNode(upd["fromClause"], innerCtes, new Map(), new Set());
      visitNode(upd["targetList"], innerCtes);
      visitNode(upd["whereClause"], innerCtes);
      visitNode(upd["returningList"], innerCtes);
      return;
    }

    if (obj["DeleteStmt"] !== undefined) {
      const del = asRecord(obj["DeleteStmt"]);
      if (del === undefined) return;
      const innerCtes = visitWithClause(del["withClause"], knownCtes);
      recordWrite(asRecord(del["relation"]), "delete", innerCtes);
      if (Array.isArray(del["returningList"]) && del["returningList"].length > 0) {
        hasReturning = true;
      }
      visitFromNode(del["usingClause"], innerCtes, new Map(), new Set());
      visitNode(del["whereClause"], innerCtes);
      visitNode(del["returningList"], innerCtes);
      return;
    }

    if (obj["MergeStmt"] !== undefined) {
      const mrg = asRecord(obj["MergeStmt"]);
      if (mrg === undefined) return;
      const innerCtes = visitWithClause(mrg["withClause"], knownCtes);
      recordWrite(asRecord(mrg["relation"]), "merge", innerCtes);
      if (Array.isArray(mrg["returningList"]) && mrg["returningList"].length > 0) {
        hasReturning = true;
      }
      visitFromNode(mrg["sourceRelation"], innerCtes, new Map(), new Set());
      visitNode(mrg["joinCondition"], innerCtes);
      visitNode(mrg["mergeWhenClauses"], innerCtes);
      visitNode(mrg["returningList"], innerCtes);
      return;
    }

    if (obj["SelectStmt"] !== undefined) {
      const sel = asRecord(obj["SelectStmt"]);
      if (sel === undefined) return;
      const innerCtes = visitWithClause(sel["withClause"], knownCtes);
      const localAliases = new Map<string, string>();
      const localReads = new Set<string>();
      visitFromNode(sel["fromClause"], innerCtes, localAliases, localReads);
      const lockClauses = sel["lockingClause"];
      if (Array.isArray(lockClauses)) {
        for (const lcEntry of lockClauses) {
          const lc = asRecord(asRecord(lcEntry)?.["LockingClause"]) ?? asRecord(lcEntry);
          if (lc === undefined || lc["strength"] === "LCS_NONE") continue;
          hasRowLock = true;
          const lockedRels = lc["lockedRels"];
          if (Array.isArray(lockedRels) && lockedRels.length > 0) {
            for (const relEntry of lockedRels) {
              const rv = asRecord(asRecord(relEntry)?.["RangeVar"]);
              const rawName = typeof rv?.["relname"] === "string" ? rv["relname"] : undefined;
              if (rawName === undefined) continue;
              const mapped = localAliases.get(rawName.toLowerCase());
              if (mapped !== undefined) {
                lockedTables.add(mapped);
              } else {
                const direct = findGraphTable(
                  graph,
                  typeof rv?.["schemaname"] === "string" ? rv["schemaname"] : undefined,
                  rawName,
                  innerCtes,
                  false,
                );
                if (direct !== null) lockedTables.add(direct.name);
              }
            }
          } else {
            for (const r of localReads) lockedTables.add(r);
          }
        }
      }
      for (const field of [
        "targetList",
        "whereClause",
        "havingClause",
        "groupClause",
        "sortClause",
        "distinctClause",
        "valuesLists",
        "limitCount",
        "limitOffset",
        "larg",
        "rarg",
      ]) {
        if (sel[field] !== undefined) visitNode(sel[field], innerCtes);
      }
      return;
    }

    if (obj["RangeVar"] !== undefined) {
      const rv = asRecord(obj["RangeVar"]);
      if (rv !== undefined) visitRangeVar(rv, knownCtes, false);
      return;
    }

    if (obj["SubLink"] !== undefined) {
      const sl = asRecord(obj["SubLink"]);
      if (sl !== undefined) {
        visitNode(sl["testexpr"], knownCtes);
        visitNode(sl["subselect"], knownCtes);
      }
      return;
    }

    for (const val of Object.values(obj)) {
      if (typeof val === "object" && val !== null) visitNode(val, knownCtes);
    }
  };

  visitNode(rootStmt, precedingCtes);

  return {
    stripped,
    writes,
    reads,
    lockedTables,
    referencedCtes,
    hasReturning,
    onConflictDoUpdate,
    hasRowLock,
  };
}

function analyzeCteSql(
  graph: Graph,
  sql: string,
  precedingCtes: ReadonlySet<string>,
  label: string,
  sqlParser?: PgQueryParserPort,
): CteSqlAnalysis {
  const stripped = stripSqlLiterals(sql);
  if (sqlParser !== undefined) {
    return analyzeCteSqlWithParser(graph, sql, stripped, precedingCtes, sqlParser, label);
  }
  return analyzeCteSqlTokens(graph, stripped, precedingCtes, label);
}

const READ_ONLY_BANNED_KEYWORDS = new Set([
  "insert",
  "delete",
  "merge",
  "truncate",
  "create",
  "alter",
  "drop",
  "grant",
  "revoke",
  "copy",
  "lock",
  "call",
]);

/**
 * Verifies a raw SQL query passed to `loadState.read.query` is strictly
 * single-statement and read-only (allowing row-locking clauses `FOR UPDATE` /
 * `FOR NO KEY UPDATE`, while rejecting DML/DDL/multi-statement `;` with
 * `PGCANON_READ_ONLY_VIOLATION`).
 */
export function assertReadOnlySql(
  graph: Graph,
  sql: string,
  label: string,
  options?: CompileCteOptions,
): void {
  const segments = lexSqlSegments(sql);
  const codeText = segments
    .filter((s) => s.kind === "code")
    .map((s) => s.text)
    .join(" ");
  const tokens = [...codeText.matchAll(CTE_TOKEN_RE)].map((m) => m[0]);
  if (tokens.includes(";")) {
    throw new PgCanonInvariantError(
      "PGCANON_READ_ONLY_VIOLATION",
      `Multi-statement SQL (';') is forbidden in read-only query "${label}"`,
    );
  }
  const sqlParser = options?.sqlParser;
  if (sqlParser !== undefined) {
    const parsed = parseCteWithPort(sqlParser, sql, label);
    const stmts = parsed.stmts ?? [];
    if (stmts.length !== 1) {
      throw new PgCanonInvariantError(
        "PGCANON_READ_ONLY_VIOLATION",
        `Expected exactly 1 statement in read-only query "${label}", got ${stmts.length}`,
      );
    }
    const rootStmt = asRecord(stmts[0]?.stmt);
    const rootKeys = rootStmt !== undefined ? Object.keys(rootStmt) : [];
    const rootKey = rootKeys.length === 1 ? rootKeys[0] : undefined;
    if (rootKey !== "SelectStmt") {
      throw new PgCanonInvariantError(
        "PGCANON_READ_ONLY_VIOLATION",
        `Read-only query "${label}" must be a SELECT statement, got "${rootKey ?? "unknown"}"`,
      );
    }
    const analysis = analyzeCteSqlWithParser(
      graph,
      sql,
      stripSqlLiterals(sql),
      new Set(),
      sqlParser,
      label,
    );
    if (analysis.writes.length > 0) {
      const first = analysis.writes[0];
      throw new PgCanonInvariantError(
        "PGCANON_READ_ONLY_VIOLATION",
        `Read-only query "${label}" contains ${first?.op.toUpperCase()} on "${first?.table.name}"`,
      );
    }
    return;
  }

  for (let i = 0; i < tokens.length; i += 1) {
    const lower = tokens[i]?.toLowerCase() ?? "";
    if (READ_ONLY_BANNED_KEYWORDS.has(lower)) {
      throw new PgCanonInvariantError(
        "PGCANON_READ_ONLY_VIOLATION",
        `Read-only query "${label}" forbids "${lower.toUpperCase()}"`,
      );
    }
    if (lower === "update") {
      const prev = tokens[i - 1]?.toLowerCase() ?? "";
      const prev2 = tokens[i - 2]?.toLowerCase() ?? "";
      const prev3 = tokens[i - 3]?.toLowerCase() ?? "";
      const isRowLock = prev === "for" || (prev === "key" && prev2 === "no" && prev3 === "for");
      if (!isRowLock) {
        throw new PgCanonInvariantError(
          "PGCANON_READ_ONLY_VIOLATION",
          `Read-only query "${label}" forbids "UPDATE"`,
        );
      }
    }
  }
}

/**
 * Compiles a multi-CTE `sqlTransition` statement and returns both the compiled
 * query and the full set of graph tables written by any stage (combining
 * declared `stage.writesTable` and SQL-extracted DML targets).
 */
export function compileCteStatementWithAnalysis(
  graph: Graph,
  label: string,
  stages: readonly CteStageSpec[],
  finalSelectSql: string,
  finalParams?: readonly {
    readonly value: unknown;
    readonly pgType: string;
    readonly sensitive?: boolean;
  }[],
  options?: CompileCteOptions,
): CompiledCteStatementResult {
  const aliases = new AliasRegistry();
  const writtenByStageIdx = new Map<string, { readonly stageName: string; readonly idx: number }>();
  const precedingCtes = new Set<string>();
  const stageAnalyses: CteSqlAnalysis[] = [];
  const sqlParser = options?.sqlParser;

  for (let i = 0; i < stages.length; i += 1) {
    const stage = stages[i];
    if (stage === undefined) continue;
    aliases.register(stage.name, `cte:${label}`);

    const analysis = analyzeCteSql(
      graph,
      stage.sql,
      precedingCtes,
      `${label}.${stage.name}`,
      sqlParser,
    );
    stageAnalyses.push(analysis);

    if (stage.locksTable !== undefined) {
      const lockTbl = getTableOrThrow(graph, stage.locksTable);
      if (isAppendOnlyTable(lockTbl)) {
        throw new PgCanonInvariantError(
          "PGCANON_APPEND_ONLY_LOCK",
          `Locking CTE "${stage.name}" cannot lock append-only table "${lockTbl.name}"`,
        );
      }
    }
    for (const lockedName of analysis.lockedTables) {
      const lockTbl = getTableOrThrow(graph, lockedName);
      if (isAppendOnlyTable(lockTbl)) {
        throw new PgCanonInvariantError(
          "PGCANON_APPEND_ONLY_LOCK",
          `CTE "${stage.name}" locks append-only table "${lockTbl.name}"`,
        );
      }
    }

    const declaredWrite =
      stage.writesTable !== undefined ? getTableOrThrow(graph, stage.writesTable) : undefined;
    const writeTables = new Map<string, AnyTableDef>();
    if (declaredWrite !== undefined) writeTables.set(declaredWrite.name, declaredWrite);
    for (const w of analysis.writes) {
      writeTables.set(w.table.name, w.table);
      if (w.op !== "insert" && isAppendOnlyTable(w.table)) {
        throw new PgCanonInvariantError(
          "PGCANON_APPEND_ONLY_MUTATION",
          `CTE "${stage.name}" cannot ${w.op.toUpperCase()} append-only table "${w.table.name}"`,
        );
      }
      if (w.op === "insert" && analysis.onConflictDoUpdate && isAppendOnlyTable(w.table)) {
        throw new PgCanonInvariantError(
          "PGCANON_APPEND_ONLY_MUTATION",
          `CTE "${stage.name}" cannot INSERT ... ON CONFLICT DO UPDATE append-only table "${w.table.name}"`,
        );
      }
    }
    if (
      declaredWrite !== undefined &&
      isAppendOnlyTable(declaredWrite) &&
      (/\b(UPDATE|DELETE|MERGE)\b/i.test(analysis.stripped) || analysis.onConflictDoUpdate)
    ) {
      throw new PgCanonInvariantError(
        "PGCANON_APPEND_ONLY_MUTATION",
        `CTE "${stage.name}" cannot UPDATE/DELETE/MERGE append-only table "${declaredWrite.name}"`,
      );
    }
    for (const writeTbl of writeTables.values()) {
      if (
        writeTbl.scope.kind === "sink" &&
        (stage.hasReturning === true || analysis.hasReturning)
      ) {
        throw new PgCanonInvariantError(
          "PGCANON_SINK_RETURNING",
          `CTE "${stage.name}" cannot use RETURNING on sink table "${writeTbl.name}"`,
        );
      }
      const existingWriter = writtenByStageIdx.get(writeTbl.name);
      if (existingWriter !== undefined && existingWriter.idx < i) {
        throw new PgCanonInvariantError(
          "PGCANON_SIBLING_CTE_WRITE_CONFLICT",
          `Sibling CTE "${stage.name}" writes table "${writeTbl.name}" already written by earlier CTE "${existingWriter.stageName}" in the same statement`,
        );
      }
      if (existingWriter === undefined) {
        writtenByStageIdx.set(writeTbl.name, { stageName: stage.name, idx: i });
      }
    }

    precedingCtes.add(stage.name.toLowerCase());
  }

  // Final SELECT must be read-only (no DML) and must not read a base table mutated by a CTE.
  const finalAnalysis = analyzeCteSql(
    graph,
    finalSelectSql,
    precedingCtes,
    `${label}.final`,
    sqlParser,
  );
  if (finalAnalysis.writes.length > 0) {
    const first = finalAnalysis.writes[0];
    throw new PgCanonInvariantError(
      "PGCANON_FINAL_SELECT_DML",
      `CTE finalSelectSql in "${label}" must be a SELECT query, found ${first?.op.toUpperCase()} on "${first?.table.name}"`,
    );
  }
  for (const lockedName of finalAnalysis.lockedTables) {
    const lockTbl = getTableOrThrow(graph, lockedName);
    if (isAppendOnlyTable(lockTbl)) {
      throw new PgCanonInvariantError(
        "PGCANON_APPEND_ONLY_LOCK",
        `CTE finalSelectSql in "${label}" locks append-only table "${lockTbl.name}"`,
      );
    }
  }

  for (let i = 0; i < stages.length; i += 1) {
    const stage = stages[i];
    const analysis = stageAnalyses[i];
    if (stage === undefined || analysis === undefined) continue;

    // Sibling read-after-write: a later CTE reading a base table mutated by an earlier CTE.
    // Pre-write reads/locks (readerIdx < writerIdx) and preceding CTE aliases are permitted.
    const allReads = new Set([...stage.readsTables, ...analysis.reads]);
    for (const readTable of allReads) {
      const writer = writtenByStageIdx.get(readTable);
      if (writer !== undefined && writer.idx < i) {
        throw new PgCanonInvariantError(
          "PGCANON_SIBLING_CTE_RAW",
          `Sibling CTE "${stage.name}" reads base table "${readTable}" modified by earlier CTE "${writer.stageName}" in the same statement (PostgreSQL CTEs share one MVCC snapshot; read the CTE alias instead)`,
        );
      }
    }

    if (stage.locksTable !== undefined) {
      const targetName = stage.name.toLowerCase();
      const consumed =
        sqlParser !== undefined
          ? [...stageAnalyses.slice(i + 1), finalAnalysis].some((a) =>
              a.referencedCtes.has(targetName),
            )
          : new RegExp(`\\b${stage.name}\\b`).test(
              [...stageAnalyses.slice(i + 1).map((a) => a.stripped), finalAnalysis.stripped].join(
                "\n",
              ),
            );
      if (!consumed) {
        throw new PgCanonInvariantError(
          "PGCANON_UNCONSUMED_LOCK_CTE",
          `Locking CTE "${stage.name}" (locking "${stage.locksTable}") is never consumed downstream`,
        );
      }
    }
  }

  for (const readTable of finalAnalysis.reads) {
    const writer = writtenByStageIdx.get(readTable);
    if (writer !== undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_SIBLING_CTE_RAW",
        `CTE finalSelectSql in "${label}" reads base table "${readTable}" modified by CTE "${writer.stageName}" in the same statement (read the CTE alias instead)`,
      );
    }
  }

  const params = new ParamCollector();
  const normalizePgTypeCast = (raw: string): string =>
    raw
      .toLowerCase()
      .replaceAll(/\s+/g, " ")
      .replaceAll(/\s*\(\s*/g, "(")
      .replaceAll(/\s*,\s*/g, ",")
      .replaceAll(/\s*\)\s*/g, ")")
      .replaceAll(/\s*\[\s*\]/g, "[]")
      .trim();

  const PG_CAST_SUFFIX_RE =
    /(?<![A-Za-z0-9_$])\$(\d+)(?:::((?:double\s+precision|character\s+varying|bit\s+varying|timestamp\s+with(?:out)?\s+time\s+zone|time\s+with(?:out)?\s+time\s+zone|[a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*)?)(?:\s*\(\s*\d+(?:\s*,\s*\d+)?\s*\))?(?:\s*\[\])*))?/gi;

  const renumberPlaceholders = (
    sql: string,
    stageLabel: string,
    stageParams?: readonly {
      readonly value: unknown;
      readonly pgType: string;
      readonly sensitive?: boolean;
    }[],
  ): string => {
    const mapping = (stageParams ?? []).map((p) => ({
      mapped: params.add(p.value, p.pgType, p.sensitive === true),
      normalizedType: normalizePgTypeCast(p.pgType),
    }));
    return mapSqlCodeSegments(sql, (code) =>
      code.replaceAll(PG_CAST_SUFFIX_RE, (_match, numStr: string, rawCast: string | undefined) => {
        const idx = Number.parseInt(numStr, 10) - 1;
        const entry = mapping[idx];
        if (entry === undefined) {
          throw new PgCanonInvariantError(
            "PGCANON_CTE_PLACEHOLDER_OUT_OF_RANGE",
            `Placeholder $${numStr} in CTE "${stageLabel}" is out of range for ${mapping.length} declared parameter(s)`,
          );
        }
        if (rawCast === undefined || normalizePgTypeCast(rawCast) === entry.normalizedType) {
          return entry.mapped;
        }
        return `(${entry.mapped})::${rawCast}`;
      }),
    );
  };

  const renderedStages = stages.map((s) => {
    const body = renumberPlaceholders(s.sql, `${label}.${s.name}`, s.params).trim();
    const indented = mapSqlCodeSegments(body, (code) => code.replaceAll("\n", "\n  "));
    return `${s.name} AS (\n  ${indented}\n)`;
  });
  const renderedFinal = renumberPlaceholders(finalSelectSql, `${label}.final`, finalParams);

  return {
    label,
    sql: [opComment(label), `WITH ${renderedStages.join(",\n")}`, renderedFinal.trim()].join("\n"),
    params: params.params,
    redactedParams: params.redactedParams,
    writtenTables: [...writtenByStageIdx.keys()],
  };
}

/**
 * Compiles a multi-CTE `sqlTransition` statement after running fail-closed SQL
 * analysis (via `options.sqlParser` PG AST when provided, else the zero-dep
 * token analyzer — never trusting self-declared metadata alone): bans `appendOnly`
 * mutations/locks, `sink` `RETURNING`, DML in `finalSelectSql`, sibling-CTE
 * read-after-write on mutated base tables, unconsumed locking CTEs, out-of-range
 * placeholders, and duplicate / `> 63`-byte names.
 */
export function compileCteStatement(
  graph: Graph,
  label: string,
  stages: readonly CteStageSpec[],
  finalSelectSql: string,
  finalParams?: readonly {
    readonly value: unknown;
    readonly pgType: string;
    readonly sensitive?: boolean;
  }[],
  options?: CompileCteOptions,
): CompiledSqlQuery {
  const { writtenTables: _writtenTables, ...compiled } = compileCteStatementWithAnalysis(
    graph,
    label,
    stages,
    finalSelectSql,
    finalParams,
    options,
  );
  return compiled;
}
