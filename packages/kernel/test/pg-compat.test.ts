/**
 * Core invariant: What the published packages promise on EVERY supported
 * PostgreSQL major, and exactly how the guarantee narrows where an older server
 * lacks a feature. Runs on 18 in `pnpm test` and on the others in `pnpm test:compat`.
 */

import {
  assertSamePgMajor,
  readPgCapabilities,
  resolvePgCapabilities,
} from "@pgcanon/core/internal";
import {
  type ClonedDatabaseHandle,
  cloneTemplateDatabase,
  createPgDriver,
  type PgDriver,
} from "@pgcanon/pgtest";
import {
  type CatalogSnapshot,
  diffCatalogSnapshots,
  emitBootstrapSql,
  introspectCatalogRaw,
  verifyAgainstReference,
  verifyRuntimeContract,
} from "@pgcanon/verify";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";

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

const cfg = inject("pgTestConfig");
const major = Math.floor(cfg.serverVersionNum / 10_000);
const otherMajorUrl = process.env["PGCANON_COMPAT_OTHER_MAJOR_URL"];
const PARENT = `pgc_compat_parent_${process.pid}`;
const CHILD = `pgc_compat_child_${process.pid}`;

const SCHEMA_SQL = `
  CREATE TABLE public.docs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id uuid,
    title text NOT NULL,
    size integer NOT NULL DEFAULT 0 CONSTRAINT docs_size_positive CHECK (size >= 0),
    CONSTRAINT docs_owner_title UNIQUE NULLS NOT DISTINCT (owner_id, title)
  );
  ALTER TABLE public.docs ENABLE ROW LEVEL SECURITY;
  CREATE POLICY docs_read ON public.docs FOR SELECT TO app_web USING (size < 100);
  GRANT SELECT ON public.docs TO app_web;
  CREATE VIEW public.big_docs WITH (security_invoker = true) AS
    SELECT d.id, d.title FROM public.docs d WHERE d.size > 10;
`;

describe("server capabilities", () => {
  it("maps each feature to the major that introduced it and rejects unsupported servers", () => {
    const features = (versionNum: number) => {
      const { versionNum: _v, major: _m, ...flags } = resolvePgCapabilities(versionNum);
      return Object.entries(flags)
        .filter(([, on]) => on)
        .map(([name]) => name);
    };
    expect(features(150_020)).toEqual([]);
    expect(features(160_016)).toEqual(["membershipGrantOptions"]);
    expect(features(170_012)).toEqual([
      "membershipGrantOptions",
      "transactionTimeout",
      "maintainPrivilege",
    ]);
    expect(features(180_007)).toHaveLength(5);
    expect(features(190_000)).toHaveLength(5);
    for (const bad of [149_999, 0, Number.NaN]) {
      expect(() => resolvePgCapabilities(bad)).toThrowError(
        expect.objectContaining({ code: "PGCANON_PG_VERSION" }),
      );
    }
    expect(() => assertSamePgMajor(180_007, 180_001)).not.toThrow();
    expect(() => assertSamePgMajor(180_007, 190_000)).toThrowError(
      expect.objectContaining({ code: "PGCANON_PG_MAJOR_MISMATCH" }),
    );
  });
});

describe(`published packages on PostgreSQL ${cfg.serverVersion}`, () => {
  let live: ClonedDatabaseHandle;
  let reference: ClonedDatabaseHandle;
  let liveAdmin: PgDriver;
  let refAdmin: PgDriver;

  beforeAll(async () => {
    const template = { adminUrl: cfg.adminUrl, templateName: cfg.templateName };
    live = await cloneTemplateDatabase(template, `pgc_compat_live_${process.pid}`);
    reference = await cloneTemplateDatabase(template, `pgc_compat_ref_${process.pid}`);
    liveAdmin = createPgDriver({ connectionString: live.urlFor("postgres"), max: 2 });
    refAdmin = createPgDriver({ connectionString: reference.urlFor("postgres"), max: 2 });
    for (const admin of [liveAdmin, refAdmin]) {
      await admin.query(emitBootstrapSql());
      await admin.query(SCHEMA_SQL);
    }
  });

  afterAll(async () => {
    await liveAdmin.query(`DROP ROLE IF EXISTS ${CHILD}, ${PARENT}`).catch(() => {});
    await Promise.allSettled([liveAdmin.close(), refAdmin.close()]);
    await live.drop();
    await reference.drop();
  });

  const verify = () =>
    verifyAgainstReference(
      liveAdmin,
      { kind: "driver", driver: refAdmin },
      { allowSameCluster: true },
    );

  /** Runs `body` inside a rolled-back transaction, returning the catalog it left behind. */
  const snapshotAfter = async (sql: string, trackedRoles?: string[]): Promise<CatalogSnapshot> => {
    const conn = await liveAdmin.connect();
    try {
      await conn.query("BEGIN ISOLATION LEVEL REPEATABLE READ");
      await conn.query(sql);
      return await introspectCatalogRaw(conn, trackedRoles ? { trackedRoles } : {});
    } finally {
      await conn.query("ROLLBACK");
      conn.release();
    }
  };

  it("bootstraps idempotently and pins transaction_timeout wherever the server has it", async () => {
    await liveAdmin.query(emitBootstrapSql());
    const pinned = await liveAdmin.query<{ readonly rolname: string }>(
      `SELECT r.rolname FROM pg_db_role_setting s JOIN pg_roles r ON r.oid = s.setrole
        WHERE s.setdatabase = 0 AND r.rolname IN ('app_web', 'app_worker')
          AND s.setconfig::text LIKE '%transaction_timeout=%' ORDER BY 1`,
    );
    expect(pinned.rows.map((r) => r.rolname)).toEqual(major >= 17 ? ["app_web", "app_worker"] : []);
  });

  it("passes the runtime contract, warning where total transaction time is unbounded", async () => {
    const report = await verifyRuntimeContract(liveAdmin);
    expect(report.ok).toBe(true);
    expect(report.verifiedSystemTableSchema).toBe("public");
    expect(report.diagnostics.map((d) => `${d.severity}:${d.code}`)).toEqual(
      major >= 17 ? [] : ["warning:KERNEL_TRANSACTION_TIMEOUT_UNAVAILABLE"],
    );
  });

  it("reports an identical schema as clean and catches planted drift", async () => {
    const clean = await verify();
    expect(clean.errors).toEqual([]);
    expect(clean.runtimeContractChecked).toBe(true);

    const ref = await introspectCatalogRaw(refAdmin);
    expect(ref.serverVersionNum).toBe(cfg.serverVersionNum);
    const faults: readonly (readonly [string, string])[] = [
      ["ALTER TABLE public.docs ALTER title DROP NOT NULL", "COLUMN_NOT_NULL_DRIFT"],
      ["ALTER TABLE public.docs DROP CONSTRAINT docs_size_positive", "MISSING_CONSTRAINT"],
      ["ALTER TABLE public.docs DISABLE ROW LEVEL SECURITY", "RLS_DISABLED"],
      ["GRANT SELECT ON public.docs TO PUBLIC", "PUBLIC_TABLE_GRANT"],
      ["GRANT DELETE ON public.docs TO app_web", "TABLE_PRIVILEGE_ESCALATION"],
      ...(major >= 17
        ? [["GRANT MAINTAIN ON public.docs TO app_web", "TABLE_PRIVILEGE_ESCALATION"] as const]
        : []),
    ];
    for (const [sql, code] of faults) {
      const report = diffCatalogSnapshots(await snapshotAfter(sql), ref);
      expect(
        report.diagnostics.map((d) => d.code),
        sql,
      ).toContain(code);
    }
  });

  it("sees whether a role membership is inherited, per grant (16+) or per member (15)", async () => {
    const setup = `CREATE ROLE ${PARENT}; CREATE ROLE ${CHILD}; GRANT ${PARENT} TO ${CHILD};`;
    const stopInheriting =
      major >= 16
        ? `GRANT ${PARENT} TO ${CHILD} WITH INHERIT FALSE;`
        : `ALTER ROLE ${CHILD} NOINHERIT;`;
    const roles = [PARENT, CHILD];
    const inherits = await snapshotAfter(setup, roles);
    const doesNot = await snapshotAfter(setup + stopInheriting, roles);
    const option = (s: CatalogSnapshot) =>
      s.trackedMemberships?.find((m) => m.member === CHILD && m.granted === PARENT);
    expect(option(inherits)).toMatchObject({ inheritOption: true, setOption: true });
    expect(option(doesNot)).toMatchObject({ inheritOption: false, setOption: true });
    expect(diffCatalogSnapshots(doesNot, inherits).diagnostics.map((d) => d.code)).toContain(
      "ROLE_MEMBERSHIP_OPTION_DRIFT",
    );
  });

  it("refuses to diff snapshots from different majors", async () => {
    const snapshot = await introspectCatalogRaw(refAdmin);
    const foreign = { ...snapshot, serverVersionNum: snapshot.serverVersionNum + 10_000 };
    expect(() => diffCatalogSnapshots(snapshot, foreign)).toThrowError(
      expect.objectContaining({ code: "PGCANON_PG_MAJOR_MISMATCH" }),
    );
  });

  it.skipIf(otherMajorUrl === undefined)(
    "refuses a live reference on another major before creating anything there",
    async () => {
      const adminUrl = otherMajorUrl ?? "";
      const other = createPgDriver({ connectionString: adminUrl, max: 1 });
      try {
        expect((await readPgCapabilities(other)).major).not.toBe(major);
        const migrations = [{ name: "1", sql: "SELECT pg_catalog.pg_sleep(0)" }];
        await expect(
          verifyAgainstReference(liveAdmin, { kind: "driver", driver: other }),
        ).rejects.toMatchObject({ code: "PGCANON_PG_MAJOR_MISMATCH" });
        await expect(
          verifyAgainstReference(liveAdmin, { kind: "migrations", adminUrl, migrations }),
        ).rejects.toMatchObject({ code: "PGCANON_PG_MAJOR_MISMATCH" });
        const created = await other.query(
          "SELECT datname FROM pg_database WHERE datname LIKE $1::text",
          [`pgc\\_ref\\_${process.pid}\\_%`],
        );
        expect(created.rows).toEqual([]);
      } finally {
        await other.close();
      }
    },
  );
});
