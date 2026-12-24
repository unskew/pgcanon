/**
 * Core invariant: tables whose names differ only in where a dot falls (`a."b.c"` and `"a.b".c`)
 * are never mistaken for each other by the audit, the catalog diff, or an ignore list.
 */

import { createPgDriver, type PgDriver } from "@pgcanon/core";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";
import { normalizeTableSet } from "../src/catalog-diff-helpers.js";
import { qualifiedName, qualifiedNameSql } from "../src/catalog-types.js";
import { auditLiveDatabase, diffCatalogSnapshots, introspectCatalogRaw } from "../src/index.js";

declare module "vitest" {
  export interface ProvidedContext {
    pgTestConfig: {
      readonly adminUrl: string;
      readonly templateName: string;
      readonly serverVersion: string;
      readonly serverVersionNum: number;
    };
  }
}

const P = `pgcdot${process.pid}`;
const WEB = `${P}_web`;
const LEFT = `a."b.c"`;
const RIGHT = `"a.b".c`;
const PAIR = `
  CREATE SCHEMA a;
  CREATE SCHEMA "a.b";
  GRANT USAGE ON SCHEMA a, "a.b" TO ${WEB};
  CREATE TABLE ${LEFT} (id int);
  CREATE TABLE ${RIGHT} (id int);
`;

let admin: PgDriver;

beforeAll(async () => {
  admin = createPgDriver({ connectionString: inject("pgTestConfig").adminUrl, max: 1 });
  await admin.query(`CREATE ROLE ${WEB} LOGIN`);
});

afterAll(async () => {
  await admin.query(`DROP ROLE IF EXISTS ${WEB}`);
  await admin.close();
});

async function withDb<T>(name: string, sql: string, fn: (db: PgDriver) => Promise<T>): Promise<T> {
  const database = `${P}_${name}`;
  await admin.query(`CREATE DATABASE ${database}`);
  const url = new URL(inject("pgTestConfig").adminUrl);
  url.pathname = `/${database}`;
  const db = createPgDriver({ connectionString: url.toString(), max: 1 });
  try {
    await db.query(sql);
    return await fn(db);
  } finally {
    await db.close();
    await admin.query(`DROP DATABASE ${database} WITH (FORCE)`);
  }
}

const roles = { trackedRoles: [WEB], runtimeRoles: [WEB] };

describe("names that contain dots", () => {
  it.each([
    ["left", LEFT, RIGHT],
    ["right", RIGHT, LEFT],
  ])("audits the %s table by its own grants", async (name, open, closed) => {
    // The later change moves the open table's catalog row, so that no row order hides a mix-up.
    const sql = `${PAIR} GRANT SELECT ON ${open} TO ${WEB}; ALTER TABLE ${closed} SET (fillfactor = 90);`;
    await withDb(`audit_${name}`, sql, async (db) => {
      const report = await auditLiveDatabase(db, roles);
      const rls = report.diagnostics.filter((d) => d.code === "AUDIT_RLS_DISABLED");
      expect(rls.map((d) => [d.severity, d.object])).toEqual([
        ["error", open],
        ["warning", closed],
      ]);

      const ignored = await auditLiveDatabase(db, { ...roles, ignoreTables: [open] });
      const left = ignored.diagnostics.filter((d) => d.code === "AUDIT_RLS_DISABLED");
      expect(left.map((d) => d.object)).toEqual([closed]);

      const both = await auditLiveDatabase(db, { ...roles, ignoreTables: ["a.b.c"] });
      expect(both.diagnostics.filter((d) => d.code === "AUDIT_RLS_DISABLED")).toEqual([]);
    });
  });

  it("names the table a materialized view copies, not its namesake", async () => {
    const copy = (view: string, table: string): string =>
      `CREATE MATERIALIZED VIEW a.${view} AS SELECT id FROM ${table}; GRANT SELECT ON a.${view} TO ${WEB};`;
    const sql = `${PAIR} ALTER TABLE ${LEFT} ENABLE ROW LEVEL SECURITY; CREATE POLICY p ON ${LEFT} USING (id = 1);
      ${copy("of_left", LEFT)} ${copy("of_right", RIGHT)}`;
    await withDb("matview", sql, async (db) => {
      const report = await auditLiveDatabase(db, roles);
      const exposed = report.diagnostics.filter(
        (d) => d.code === "AUDIT_MATVIEW_EXPOSES_RLS_TABLE",
      );
      expect(exposed.map((d) => d.object)).toEqual(["a.of_left"]);
      expect(exposed[0]?.message).toContain(LEFT);
    });
  });

  it("diffs the grants of each table against its own reference", async () => {
    const snapshot = (name: string, open: string) =>
      withDb(name, `${PAIR} GRANT SELECT ON ${open} TO ${WEB};`, (db) =>
        introspectCatalogRaw(db, roles),
      );
    const reference = await snapshot("diff_ref", LEFT);
    const live = await snapshot("diff_live", RIGHT);
    const drift = diffCatalogSnapshots(live, reference).diagnostics.filter(
      (d) => d.object.includes(WEB) || d.message.includes(WEB),
    );
    expect(drift.some((d) => d.remediationSql?.includes(`REVOKE SELECT ON TABLE "a.b"."c"`))).toBe(
      true,
    );
    expect(drift.some((d) => d.remediationSql?.includes(`GRANT SELECT ON TABLE "a"."b.c"`))).toBe(
      true,
    );
    expect(diffCatalogSnapshots(live, live).diagnostics).toEqual([]);
  });

  it("builds the same name in SQL and in TypeScript, and reads it back", async () => {
    const parts = ["a", "b.c", "a.b", 'q"q', '"q"', '".', ".", "Mixed Case", "ü.é", "back\\slash"];
    const pairs = parts.flatMap((schema) => parts.map((name) => [schema, name] as const));
    const res = await admin.query<{ readonly q: string }>(
      `SELECT ${qualifiedNameSql("p.s", "p.n")} AS q
         FROM (SELECT x.s::name AS s, x.n::name AS n, x.i
                 FROM unnest($1::text[], $2::text[]) WITH ORDINALITY AS x (s, n, i)) p
        ORDER BY p.i`,
      [pairs.map(([s]) => s), pairs.map(([, n]) => n)],
    );
    const names = pairs.map(([s, n]) => qualifiedName(s, n));
    expect(res.rows.map((r) => r.q)).toEqual(names);
    expect(new Set(names).size).toBe(pairs.length);
    expect([...normalizeTableSet(names, "public")]).toEqual(names);
  });

  it("reads an ignore list as names are written in SQL", () => {
    const read = (raw: string): string[] => [...normalizeTableSet([raw], "public")];
    expect(read("jobs")).toEqual(["public.jobs"]);
    expect(read("app.jobs")).toEqual(["app.jobs"]);
    expect(read('app."Jobs"')).toEqual(["app.Jobs"]);
    expect(read('"v1.jobs"')).toEqual(['public."v1.jobs"']);
    expect(read('app."v1.jobs"')).toEqual(['app."v1.jobs"']);
    // Without quotes it could mean either table, so it stands for both.
    expect(read("a.b.c")).toEqual(['a."b.c"', '"a.b".c']);
  });
});
