/**
 * Core invariant: a catalog diff that is told no role names still compares the application's
 * roles, whatever they are called, and reports nothing about roles of other applications.
 *
 * Live changes are made in a transaction that is rolled back, so that the reference, read on
 * another connection of the same server, does not see them.
 */

import {
  createPgDriver,
  defineOverlay,
  type PgConnection,
  type PgDriver,
  type PgLeasedConnection,
  type VerifyDiagnostic,
} from "@pgcanon/core";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";
import { tupleKey } from "../src/catalog-diff-helpers.js";
import { resolveExtraPartitionAncestors } from "../src/catalog-partitions.js";
import { compareExplicitAcls } from "../src/catalog-privileges.js";
import type {
  CatalogGrantInfo,
  CatalogPartitionInfo,
  CatalogSnapshot,
} from "../src/catalog-types.js";
import {
  auditLiveDatabase,
  diffCatalogSnapshots,
  introspectCatalogRaw,
  type VerifyAgainstReferenceOptions,
  verifyAgainstReference,
} from "../src/index.js";

const P = `pgcdiffroles${process.pid}`;
const APP = `${P}_app`;
const OWNER = `${P}_owner`;
const LOGIN = `${P}_login`;
const OTHER = `${P}_other`;
const ROLES = [LOGIN, APP, OWNER, OTHER];

const SCHEMA = `
  CREATE SCHEMA shop AUTHORIZATION ${OWNER};
  SET ROLE ${OWNER};
  CREATE TABLE shop.ledger (id int PRIMARY KEY, amount int NOT NULL);
  CREATE SEQUENCE shop.numbers;
  CREATE FUNCTION shop.total() RETURNS int LANGUAGE sql AS 'SELECT 1';
  GRANT USAGE ON SCHEMA shop TO ${APP};
  GRANT SELECT, INSERT ON shop.ledger TO ${APP};
  RESET ROLE;
  CREATE SCHEMA side;
  CREATE TABLE side.notes (id int);
`;

let admin: PgDriver;
let live: PgDriver;
let reference: PgDriver;

function connect(database: string): PgDriver {
  const url = new URL(inject("pgTestConfig").adminUrl);
  url.pathname = `/${database}`;
  return createPgDriver({ connectionString: url.toString(), max: 1 });
}

beforeAll(async () => {
  admin = createPgDriver({ connectionString: inject("pgTestConfig").adminUrl, max: 1 });
  await admin.query(`CREATE ROLE ${OWNER}; CREATE ROLE ${APP}; CREATE ROLE ${LOGIN} LOGIN;
    CREATE ROLE ${OTHER} LOGIN; GRANT ${APP} TO ${LOGIN}`);
  await admin.query(`CREATE DATABASE ${P}_live`);
  await admin.query(`CREATE DATABASE ${P}_ref`);
  live = connect(`${P}_live`);
  reference = connect(`${P}_ref`);
  await live.query(SCHEMA);
  await reference.query(SCHEMA);
});

afterAll(async () => {
  await live?.close();
  await reference?.close();
  await admin.query(`DROP DATABASE IF EXISTS ${P}_live WITH (FORCE)`);
  await admin.query(`DROP DATABASE IF EXISTS ${P}_ref WITH (FORCE)`);
  for (const role of ROLES) await admin.query(`DROP ROLE IF EXISTS ${role}`);
  await admin.close();
});

/** What the diff says that names one of this file's roles, after `change` on the live side. */
async function diffAfter(
  change: string,
  options?: VerifyAgainstReferenceOptions,
): Promise<{ readonly found: readonly string[]; readonly all: readonly VerifyDiagnostic[] }> {
  const conn = await live.connect();
  try {
    await conn.query("BEGIN ISOLATION LEVEL REPEATABLE READ");
    if (change !== "") await conn.query(change);
    const report = await verifyAgainstReference(
      conn as PgConnection,
      { kind: "driver", driver: reference },
      { checkRuntimeContract: "never", ...options },
    );
    const mine = report.diagnostics.filter((d) => d.object.includes(P));
    return {
      found: mine.map((d) => `${d.severity} ${d.code} ${d.object}`).sort(),
      all: report.diagnostics,
    };
  } finally {
    await conn.query("ROLLBACK");
    conn.release();
  }
}

describe("a diff that is given no role names", () => {
  it("reports nothing when the databases agree", async () => {
    const { found, all } = await diffAfter("");
    expect(found).toEqual([]);
    expect(all.filter((d) => d.code === "UNMATCHED_TRACKED_ROLES")).toEqual([]);
  });

  it.each([
    ["a table privilege", `GRANT UPDATE ON shop.ledger TO ${APP}`, "TABLE_PRIVILEGE_ESCALATION"],
    [
      "a column privilege",
      `GRANT UPDATE (amount) ON shop.ledger TO ${APP}`,
      "COLUMN_PRIVILEGE_ESCALATION",
    ],
    ["schema CREATE", `GRANT CREATE ON SCHEMA shop TO ${APP}`, "SCHEMA_CREATE_ESCALATION"],
    ["schema USAGE", `GRANT USAGE ON SCHEMA side TO ${APP}`, "SCHEMA_USAGE_DRIFT"],
    ["a lost privilege", `REVOKE INSERT ON shop.ledger FROM ${APP}`, "MISSING_TABLE_PRIVILEGE"],
    ["BYPASSRLS", `ALTER ROLE ${APP} BYPASSRLS`, "ROLE_FLAGS_DRIFT"],
    ["SUPERUSER", `ALTER ROLE ${APP} SUPERUSER`, "ROLE_FLAGS_DRIFT"],
    ["the owner's role", `GRANT ${OWNER} TO ${APP}`, "EXTRA_ROLE_MEMBERSHIP"],
    ["a role setting", `ALTER ROLE ${APP} SET row_security = off`, "ROLE_SETTINGS_DRIFT"],
  ])("reports %s of an application role", async (_what, change, code) => {
    const { found } = await diffAfter(change);
    expect(found.filter((f) => f.startsWith(`error ${code} `) && f.includes(APP))).not.toEqual([]);
  });

  it("follows logins that only act as a role with grants, and the owner", async () => {
    expect((await diffAfter(`ALTER ROLE ${LOGIN} BYPASSRLS`)).found).toEqual([
      `error ROLE_FLAGS_DRIFT role:${LOGIN}`,
    ]);
    expect((await diffAfter(`ALTER ROLE ${OWNER} LOGIN`)).found).toEqual([
      `error ROLE_FLAGS_DRIFT role:${OWNER}`,
    ]);
    expect((await diffAfter(`GRANT CREATE ON SCHEMA side TO ${OWNER}`)).found).toEqual([
      `error SCHEMA_CREATE_ESCALATION schema:side:${OWNER}`,
    ]);
  });

  it("still finds the change when one of pgcanon's own role names exists too", async () => {
    // The global setup creates it.
    const own = await admin.query("SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'app_web'");
    expect(own.rows).toHaveLength(1);
    const { found } = await diffAfter(`GRANT UPDATE ON shop.ledger TO ${APP}`);
    expect(found).toContain(`error TABLE_PRIVILEGE_ESCALATION table:shop.ledger:${APP}`);
  });

  it("leaves alone roles that have nothing to do with the database", async () => {
    expect(
      (await diffAfter(`ALTER ROLE ${OTHER} BYPASSRLS; CREATE ROLE ${P}_stranger LOGIN SUPERUSER`))
        .found,
    ).toEqual([]);
    expect((await diffAfter(`GRANT SELECT ON side.notes TO ${OTHER}`)).found).toContain(
      `error TABLE_PRIVILEGE_ESCALATION table:side.notes:${OTHER}`,
    );
  });

  it("reports a role with grants that only one server has once, not once per object", async () => {
    const { found } = await diffAfter(
      `CREATE ROLE ${P}_new; GRANT USAGE ON SCHEMA shop TO ${P}_new`,
    );
    expect(found).toEqual([`error EXTRA_ROLE role:${P}_new`]);
    const { found: renamed } = await diffAfter(`ALTER ROLE ${APP} RENAME TO ${P}_renamed`);
    expect(renamed).toEqual(
      expect.arrayContaining([
        `error EXTRA_ROLE role:${P}_renamed`,
        `error MISSING_ROLE role:${APP}`,
      ]),
    );
  });

  it("does not look for roles in what it is told to ignore", async () => {
    const change = `CREATE ROLE ${P}_new; GRANT SELECT ON side.notes TO ${P}_new`;
    expect((await diffAfter(change)).found).toContain(`error EXTRA_ROLE role:${P}_new`);
    expect((await diffAfter(change, { ignoreTables: ["side.notes"] })).found).toEqual([]);
    expect((await diffAfter(change, { ignoreSchemas: ["side"] })).found).toEqual([]);
  });

  it("accepts another owner under ignoreOwners, and an administrator the caller allows", async () => {
    const owner = `CREATE ROLE ${P}_host; GRANT ${P}_host TO CURRENT_USER;
      ALTER TABLE side.notes OWNER TO ${P}_host; ALTER SCHEMA side OWNER TO ${P}_host`;
    expect((await diffAfter(owner, { ignoreOwners: true })).found).toEqual([]);

    const member = `CREATE ROLE ${P}_host LOGIN CREATEROLE; GRANT ${APP} TO ${P}_host`;
    expect((await diffAfter(member)).found).toEqual([
      `error EXTRA_ROLE_MEMBERSHIP role:${P}_host->${APP}`,
    ]);
    expect((await diffAfter(member, { allowedRoleMembers: [`${P}_host`] })).found).toEqual([]);
  });
});

describe("a diff that is given role names", () => {
  it("compares those roles and no others", async () => {
    const change = `GRANT UPDATE ON shop.ledger TO ${APP}; ALTER ROLE ${OWNER} BYPASSRLS`;
    const { found } = await diffAfter(change, { trackedRoles: [OWNER], runtimeRoles: [] });
    expect(found).toEqual([`error ROLE_FLAGS_DRIFT role:${OWNER}`]);
  });

  it("reports a name that neither server knows", async () => {
    const { found } = await diffAfter("", {
      trackedRoles: [APP, `${P}_typo`],
      runtimeRoles: [APP],
    });
    expect(found).toEqual([`error UNKNOWN_ROLE role:${P}_typo`]);
  });

  it("holds only named runtime roles to the overlay's runtime rules", async () => {
    const overlay = (runtimeRoles?: readonly string[]) =>
      defineOverlay({
        tables: { "shop.ledger": { scope: { kind: "global", public: true } } },
        unclassifiedTables: ["side.notes"],
        ...(runtimeRoles !== undefined ? { runtimeRoles } : {}),
      });
    const change = `GRANT TRUNCATE ON shop.ledger TO ${APP}`;
    const codes = async (roles?: readonly string[]) =>
      (await diffAfter(change, { overlay: overlay(roles) })).found.map((f) => f.split(" ")[1]);
    expect(await codes()).toContain("TABLE_PRIVILEGE_ESCALATION");
    expect(await codes()).not.toContain("FORBIDDEN_RUNTIME_PRIVILEGE");
    expect(await codes([APP])).toContain("FORBIDDEN_RUNTIME_PRIVILEGE");
  });
});

describe("explicit ACL provenance, grant options, column REFERENCES, and tracked schema USAGE", () => {
  const ACL_PREFIX = `pgcacl${process.pid}`;
  const ACL_OWNER = `${ACL_PREFIX}_owner`;
  const ACL_APP = `${ACL_PREFIX}_app`;
  const ACL_GRP = `${ACL_PREFIX}_grp`;
  const ACL_DELEGATOR = `${ACL_PREFIX}_del`;
  const ACL_ROLES = [ACL_OWNER, ACL_APP, ACL_GRP, ACL_DELEGATOR];

  const ACL_SCHEMA = `
    CREATE SCHEMA acl_s AUTHORIZATION ${ACL_OWNER};
    CREATE SCHEMA acl_other;
    CREATE SCHEMA acl_other_grp;
    GRANT USAGE ON SCHEMA acl_s TO ${ACL_APP}, ${ACL_GRP}, ${ACL_DELEGATOR};
    GRANT USAGE ON SCHEMA acl_other TO ${ACL_OWNER};
    GRANT USAGE ON SCHEMA acl_other_grp TO ${ACL_GRP}, ${ACL_OWNER};
    GRANT ${ACL_GRP} TO ${ACL_APP};
    GRANT ${ACL_GRP} TO ${ACL_OWNER};
    SET ROLE ${ACL_OWNER};
    CREATE TABLE acl_s.items (id int PRIMARY KEY, col_a int, col_b int);
    CREATE TABLE acl_s.untouched (id int PRIMARY KEY);
    CREATE TABLE acl_s.col_mask (id int PRIMARY KEY, col_a int, col_b int);
    CREATE TABLE acl_s.refs (id int PRIMARY KEY, col_a int, col_b int);
    CREATE TABLE acl_s.tbl_grp (id int PRIMARY KEY, val int);
    CREATE FUNCTION acl_s.fn() RETURNS int LANGUAGE sql AS 'SELECT 1';
    CREATE FUNCTION acl_s.fn_grp() RETURNS int LANGUAGE sql AS 'SELECT 2';
    REVOKE EXECUTE ON FUNCTION acl_s.fn() FROM PUBLIC;
    REVOKE EXECUTE ON FUNCTION acl_s.fn_grp() FROM PUBLIC;
    GRANT SELECT ON acl_s.items TO ${ACL_APP};
    GRANT SELECT ON acl_s.items TO ${ACL_DELEGATOR} WITH GRANT OPTION;
    GRANT SELECT (col_a) ON acl_s.col_mask TO ${ACL_APP};
    GRANT SELECT ON acl_s.col_mask TO ${ACL_APP};
    GRANT REFERENCES (col_a) ON acl_s.refs TO ${ACL_APP};
    GRANT SELECT ON acl_s.tbl_grp TO ${ACL_GRP};
    GRANT SELECT ON acl_s.tbl_grp TO ${ACL_APP};
    GRANT EXECUTE ON FUNCTION acl_s.fn() TO ${ACL_APP};
    GRANT EXECUTE ON FUNCTION acl_s.fn_grp() TO ${ACL_GRP};
    GRANT EXECUTE ON FUNCTION acl_s.fn_grp() TO ${ACL_APP};
    RESET ROLE;
  `;

  let aclLive: PgDriver;
  let aclRef: PgDriver;

  beforeAll(async () => {
    await admin.query(
      `CREATE ROLE ${ACL_OWNER}; CREATE ROLE ${ACL_APP}; CREATE ROLE ${ACL_GRP}; CREATE ROLE ${ACL_DELEGATOR};`,
    );
    await admin.query(`CREATE DATABASE ${ACL_PREFIX}_live`);
    await admin.query(`CREATE DATABASE ${ACL_PREFIX}_ref`);
    aclLive = connect(`${ACL_PREFIX}_live`);
    aclRef = connect(`${ACL_PREFIX}_ref`);
    await aclLive.query(ACL_SCHEMA);
    await aclRef.query(ACL_SCHEMA);
  });

  afterAll(async () => {
    await aclLive?.close();
    await aclRef?.close();
    await admin.query(`DROP DATABASE IF EXISTS ${ACL_PREFIX}_live WITH (FORCE)`);
    await admin.query(`DROP DATABASE IF EXISTS ${ACL_PREFIX}_ref WITH (FORCE)`);
    for (const role of ACL_ROLES) await admin.query(`DROP ROLE IF EXISTS ${role}`);
  });

  async function diffAcl(
    liveChange: string,
    refChange = "",
    mode: "exact" | "compatible" = "exact",
  ): Promise<readonly VerifyDiagnostic[]> {
    const liveConn = await aclLive.connect();
    const refConn = await aclRef.connect();
    try {
      await liveConn.query("BEGIN ISOLATION LEVEL REPEATABLE READ");
      await refConn.query("BEGIN ISOLATION LEVEL REPEATABLE READ");
      if (liveChange !== "") await liveConn.query(liveChange);
      if (refChange !== "") await refConn.query(refChange);
      const report = await verifyAgainstReference(
        liveConn as PgConnection,
        { kind: "driver", driver: refConn as PgConnection },
        { checkRuntimeContract: "never", mode },
      );
      return report.diagnostics;
    } finally {
      await liveConn.query("ROLLBACK");
      await refConn.query("ROLLBACK");
      liveConn.release();
      refConn.release();
    }
  }

  it("PG-W1: detects WITH GRANT OPTION drift on tables, columns, functions, and schemas", async () => {
    const tableUp = await diffAcl(
      `SET ROLE ${ACL_OWNER}; GRANT SELECT ON acl_s.items TO ${ACL_APP} WITH GRANT OPTION; RESET ROLE;`,
    );
    expect(tableUp).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          code: "GRANT_OPTION_DRIFT",
          object: `table:acl_s.items:${ACL_APP}`,
          remediationSql: expect.stringContaining("REVOKE GRANT OPTION FOR SELECT"),
        }),
      ]),
    );
    const tableUpCompat = await diffAcl(
      `SET ROLE ${ACL_OWNER}; GRANT SELECT ON acl_s.items TO ${ACL_APP} WITH GRANT OPTION; RESET ROLE;`,
      "",
      "compatible",
    );
    expect(tableUpCompat).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          code: "GRANT_OPTION_DRIFT",
          object: `table:acl_s.items:${ACL_APP}`,
        }),
      ]),
    );

    // Reverse direction: missing grant option fails exact mode and passes compatible mode.
    const tableDownExact = await diffAcl(
      "",
      `SET ROLE ${ACL_OWNER}; GRANT SELECT ON acl_s.items TO ${ACL_APP} WITH GRANT OPTION; RESET ROLE;`,
    );
    expect(tableDownExact).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          code: "GRANT_OPTION_DRIFT",
          object: `table:acl_s.items:${ACL_APP}`,
          remediationSql: expect.stringContaining("WITH GRANT OPTION"),
        }),
      ]),
    );
    const tableDownCompat = await diffAcl(
      "",
      `SET ROLE ${ACL_OWNER}; GRANT SELECT ON acl_s.items TO ${ACL_APP} WITH GRANT OPTION; RESET ROLE;`,
      "compatible",
    );
    expect(tableDownCompat.filter((d) => d.object.includes("acl_s.items"))).toEqual([]);

    const colUp = await diffAcl(
      `SET ROLE ${ACL_OWNER}; GRANT SELECT (col_a) ON acl_s.col_mask TO ${ACL_APP} WITH GRANT OPTION; RESET ROLE;`,
    );
    expect(colUp).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          code: "GRANT_OPTION_DRIFT",
          object: `column:acl_s.col_mask.col_a:${ACL_APP}`,
          remediationSql: expect.stringContaining('REVOKE GRANT OPTION FOR SELECT ("col_a")'),
        }),
      ]),
    );

    const fnUp = await diffAcl(
      `SET ROLE ${ACL_OWNER}; GRANT EXECUTE ON FUNCTION acl_s.fn() TO ${ACL_APP} WITH GRANT OPTION; RESET ROLE;`,
    );
    expect(fnUp).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          code: "GRANT_OPTION_DRIFT",
          object: `function:acl_s.fn():${ACL_APP}`,
          remediationSql: expect.stringContaining("REVOKE GRANT OPTION FOR EXECUTE"),
        }),
      ]),
    );

    const schemaUp = await diffAcl(`GRANT USAGE ON SCHEMA acl_s TO ${ACL_APP} WITH GRANT OPTION;`);
    expect(schemaUp).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          code: "GRANT_OPTION_DRIFT",
          object: `schema:acl_s:${ACL_APP}`,
          remediationSql: expect.stringContaining("REVOKE GRANT OPTION FOR USAGE"),
        }),
      ]),
    );
  });

  it("PG-W2: detects masked direct grants, grantor changes, owner ACL revokes, and ignores materialized default ACLs", async () => {
    // 1. Revoking direct table grant masked by inherited group privilege.
    const maskedTblExact = await diffAcl(
      `SET ROLE ${ACL_OWNER}; REVOKE SELECT ON acl_s.tbl_grp FROM ${ACL_APP}; RESET ROLE;`,
    );
    expect(maskedTblExact).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          code: "ACL_PROVENANCE_DRIFT",
          object: `table:acl_s.tbl_grp:${ACL_APP}`,
        }),
      ]),
    );
    const maskedTblCompat = await diffAcl(
      `SET ROLE ${ACL_OWNER}; REVOKE SELECT ON acl_s.tbl_grp FROM ${ACL_APP}; RESET ROLE;`,
      "",
      "compatible",
    );
    expect(maskedTblCompat.filter((d) => d.object.includes("tbl_grp"))).toEqual([]);

    // 2. Changing grantor of an otherwise identical SELECT grant.
    const grantorExact = await diffAcl(
      `SET ROLE ${ACL_OWNER}; REVOKE SELECT ON acl_s.items FROM ${ACL_APP}; RESET ROLE;
       SET ROLE ${ACL_DELEGATOR}; GRANT SELECT ON acl_s.items TO ${ACL_APP}; RESET ROLE;`,
    );
    expect(grantorExact).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          code: "ACL_PROVENANCE_DRIFT",
          object: `table:acl_s.items:${ACL_APP}`,
          message: expect.stringContaining(`grantor=${ACL_DELEGATOR}`),
          remediationSql: expect.stringContaining(`SET ROLE "${ACL_DELEGATOR}"`),
        }),
        expect.objectContaining({
          code: "ACL_PROVENANCE_DRIFT",
          object: `table:acl_s.items:${ACL_APP}`,
          message: expect.stringContaining(`grantor=${ACL_OWNER}`),
        }),
      ]),
    );
    const grantorCompat = await diffAcl(
      `SET ROLE ${ACL_OWNER}; REVOKE SELECT ON acl_s.items FROM ${ACL_APP}; RESET ROLE;
       SET ROLE ${ACL_DELEGATOR}; GRANT SELECT ON acl_s.items TO ${ACL_APP}; RESET ROLE;`,
      "",
      "compatible",
    );
    expect(grantorCompat.filter((d) => d.object.includes("acl_s.items"))).toEqual([]);

    // 3. Owner ACL revocation must not be skipped.
    const ownerRevoke = await diffAcl(
      `SET ROLE ${ACL_OWNER}; REVOKE DELETE ON acl_s.items FROM ${ACL_OWNER}; RESET ROLE;`,
    );
    expect(ownerRevoke).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          code: "ACL_PROVENANCE_DRIFT",
          object: `table:acl_s.items:${ACL_OWNER}`,
          message: expect.stringContaining("DELETE"),
        }),
      ]),
    );

    // 4. Materializing default owner relacl via GRANT+REVOKE must not trigger false drift.
    const grantThenRevoke = await diffAcl(
      `SET ROLE ${ACL_OWNER}; GRANT TRUNCATE ON acl_s.untouched TO ${ACL_APP}; REVOKE TRUNCATE ON acl_s.untouched FROM ${ACL_APP}; RESET ROLE;`,
    );
    expect(grantThenRevoke.filter((d) => d.code !== "SAME_CLUSTER_REFERENCE")).toEqual([]);

    // 5. Masked direct column grant and masked direct function EXECUTE grant.
    const maskedCol = await diffAcl(
      `SET ROLE ${ACL_OWNER}; REVOKE SELECT (col_a) ON acl_s.col_mask FROM ${ACL_APP}; RESET ROLE;`,
    );
    expect(maskedCol).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          code: "ACL_PROVENANCE_DRIFT",
          object: `column:acl_s.col_mask.col_a:${ACL_APP}`,
        }),
      ]),
    );

    const maskedFn = await diffAcl(
      `SET ROLE ${ACL_OWNER}; REVOKE EXECUTE ON FUNCTION acl_s.fn_grp() FROM ${ACL_APP}; RESET ROLE;`,
    );
    expect(maskedFn).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          code: "ACL_PROVENANCE_DRIFT",
          object: `function:acl_s.fn_grp():${ACL_APP}`,
        }),
      ]),
    );
  });

  it("PG-W3: detects moving column-level REFERENCES between columns and REFERENCES grant option drift", async () => {
    const moveSql = `SET ROLE ${ACL_OWNER}; REVOKE REFERENCES (col_a) ON acl_s.refs FROM ${ACL_APP}; GRANT REFERENCES (col_b) ON acl_s.refs TO ${ACL_APP}; RESET ROLE;`;
    for (const mode of ["exact", "compatible"] as const) {
      const diags = await diffAcl(moveSql, "", mode);
      expect(diags).toEqual(
        expect.arrayContaining([
          expect.objectContaining({
            code: "COLUMN_PRIVILEGE_ESCALATION",
            object: `column:acl_s.refs.col_b:${ACL_APP}`,
          }),
          expect.objectContaining({
            code: "MISSING_COLUMN_PRIVILEGE",
            object: `column:acl_s.refs.col_a:${ACL_APP}`,
          }),
        ]),
      );
    }

    const refGrantOpt = await diffAcl(
      `SET ROLE ${ACL_OWNER}; GRANT REFERENCES (col_a) ON acl_s.refs TO ${ACL_APP} WITH GRANT OPTION; RESET ROLE;`,
    );
    expect(refGrantOpt).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          code: "GRANT_OPTION_DRIFT",
          object: `column:acl_s.refs.col_a:${ACL_APP}`,
        }),
      ]),
    );
  });

  it("PG-W4: detects schema USAGE drift and masked explicit USAGE ACL drift on tracked owner roles", async () => {
    const usageRevoke = await diffAcl(`REVOKE USAGE ON SCHEMA acl_other FROM ${ACL_OWNER};`);
    expect(usageRevoke).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          code: "SCHEMA_USAGE_DRIFT",
          object: `schema:acl_other:${ACL_OWNER}`,
        }),
      ]),
    );

    const maskedSchemaUsage = await diffAcl(
      `REVOKE USAGE ON SCHEMA acl_other_grp FROM ${ACL_OWNER};`,
    );
    expect(maskedSchemaUsage).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          code: "ACL_PROVENANCE_DRIFT",
          object: `schema:acl_other_grp:${ACL_OWNER}`,
        }),
      ]),
    );
  });

  it("PG-W1/PG-W2: catches grant-option escapes in compatible mode and drift on shared untracked grantees", async () => {
    // 1. Group-inherited SELECT on ref + direct GRANT SELECT WITH GRANT OPTION on live (compatible mode).
    const grpGrantOptCompat = await diffAcl(
      `SET ROLE ${ACL_OWNER}; GRANT SELECT ON acl_s.tbl_grp TO ${ACL_APP} WITH GRANT OPTION; RESET ROLE;`,
      `SET ROLE ${ACL_OWNER}; REVOKE SELECT ON acl_s.tbl_grp FROM ${ACL_APP}; RESET ROLE;`,
      "compatible",
    );
    expect(grpGrantOptCompat).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          code: "GRANT_OPTION_DRIFT",
          object: `table:acl_s.tbl_grp:${ACL_APP}`,
        }),
      ]),
    );

    // 2. Table-level SELECT on ref + column-level GRANT SELECT (col_a) WITH GRANT OPTION on live (compatible mode).
    const colGrantOptCompat = await diffAcl(
      `SET ROLE ${ACL_OWNER}; GRANT SELECT (col_a) ON acl_s.col_mask TO ${ACL_APP} WITH GRANT OPTION; RESET ROLE;`,
      `SET ROLE ${ACL_OWNER}; REVOKE SELECT (col_a) ON acl_s.col_mask FROM ${ACL_APP}; RESET ROLE;`,
      "compatible",
    );
    expect(colGrantOptCompat).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          code: "GRANT_OPTION_DRIFT",
          object: `column:acl_s.col_mask.col_a:${ACL_APP}`,
        }),
      ]),
    );

    // 3. Shared untracked grantee U (present on both live & ref, omitted from trackedRoles):
    //    exact mode catches grant-option, extra priv, and grantor drift; compatible mode catches grant-option.
    const diffUntracked = async (
      liveSql: string,
      mode: "exact" | "compatible",
      restrictToTrackedRoles = false,
    ): Promise<readonly VerifyDiagnostic[]> => {
      const liveConn = await aclLive.connect();
      const refConn = await aclRef.connect();
      try {
        await liveConn.query("BEGIN ISOLATION LEVEL REPEATABLE READ");
        await refConn.query("BEGIN ISOLATION LEVEL REPEATABLE READ");
        await liveConn.query(liveSql);
        const liveSnap = await introspectCatalogRaw(liveConn as PgConnection, {
          trackedRoles: [ACL_OWNER],
          runtimeRoles: [],
        });
        const refSnap = await introspectCatalogRaw(refConn as PgConnection, {
          trackedRoles: [ACL_OWNER],
          runtimeRoles: [],
        });
        return diffCatalogSnapshots(liveSnap, refSnap, {
          mode,
          ...(restrictToTrackedRoles ? { restrictToTrackedRoles: true } : {}),
        }).diagnostics;
      } finally {
        await liveConn.query("ROLLBACK");
        await refConn.query("ROLLBACK");
        liveConn.release();
        refConn.release();
      }
    };

    const untrackedGrantOptSql = `SET ROLE ${ACL_OWNER}; GRANT SELECT ON acl_s.items TO ${ACL_APP} WITH GRANT OPTION; RESET ROLE;`;
    for (const mode of ["exact", "compatible"] as const) {
      const diags = await diffUntracked(untrackedGrantOptSql, mode);
      expect(diags).toEqual(
        expect.arrayContaining([
          expect.objectContaining({
            code: "GRANT_OPTION_DRIFT",
            object: `table:acl_s.items:${ACL_APP}`,
          }),
        ]),
      );
    }

    const untrackedExtraPriv = await diffUntracked(
      `SET ROLE ${ACL_OWNER}; GRANT DELETE ON acl_s.items TO ${ACL_APP}; RESET ROLE;`,
      "exact",
    );
    expect(untrackedExtraPriv).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          code: "ACL_PROVENANCE_DRIFT",
          object: `table:acl_s.items:${ACL_APP}`,
          message: expect.stringContaining("DELETE"),
        }),
      ]),
    );

    const untrackedGrantor = await diffUntracked(
      `SET ROLE ${ACL_OWNER}; REVOKE SELECT ON acl_s.items FROM ${ACL_APP}; RESET ROLE;
       SET ROLE ${ACL_DELEGATOR}; GRANT SELECT ON acl_s.items TO ${ACL_APP}; RESET ROLE;`,
      "exact",
    );
    expect(untrackedGrantor).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          code: "ACL_PROVENANCE_DRIFT",
          object: `table:acl_s.items:${ACL_APP}`,
          message: expect.stringContaining(`grantor=${ACL_DELEGATOR}`),
        }),
      ]),
    );

    const restricted = await diffUntracked(
      `SET ROLE ${ACL_OWNER}; GRANT DELETE ON acl_s.items TO ${ACL_APP}; RESET ROLE;`,
      "exact",
      true,
    );
    expect(restricted.filter((d) => d.object.includes(ACL_APP))).toEqual([]);
  });
});

describe("explicit grants of owners", () => {
  it("reads objects whose privileges were all revoked, in the diff and in the audit", async () => {
    const revokeAll = `REVOKE ALL ON side.notes FROM CURRENT_USER;
      REVOKE ALL ON SCHEMA side FROM CURRENT_USER;
      REVOKE ALL ON FUNCTION shop.total() FROM PUBLIC, ${OWNER}`;
    const { all } = await diffAfter(revokeAll, { mode: "exact" });
    for (const object of ["table:side.notes:", "schema:side:", "function:shop.total()"]) {
      expect(
        all.filter((d) => d.severity === "error" && d.object.startsWith(object)),
        object,
      ).not.toEqual([]);
    }
    const conn = await live.connect();
    try {
      await conn.query("BEGIN ISOLATION LEVEL REPEATABLE READ");
      await conn.query(revokeAll);
      const report = await auditLiveDatabase(conn as PgConnection, { trackedRoles: [APP] });
      expect(report.summary.tablesAudited).toBe(2);
    } finally {
      await conn.query("ROLLBACK");
      conn.release();
    }
  });

  it("reports an owner that differs once, or not at all with ignoreOwners", async () => {
    const change = `ALTER TABLE side.notes OWNER TO ${OTHER}`;
    const about = (all: readonly VerifyDiagnostic[]): readonly string[] =>
      all.filter((d) => d.object.includes("side.notes")).map((d) => d.code);
    const options = { mode: "exact", trackedRoles: [APP] } as const;
    expect(about((await diffAfter(change, options)).all)).toEqual(["TABLE_OWNER_DRIFT"]);
    expect(about((await diffAfter(change, { ...options, ignoreOwners: true })).all)).toEqual([]);
  });

  it("compares the two owners with each other, not with their grants on the other server", () => {
    const grant = (grantee: string, privilege: string, grantor: string): CatalogGrantInfo => ({
      grantee,
      grantor,
      privilege,
      isGrantable: false,
    });
    const compare = (
      liveAcl: readonly CatalogGrantInfo[],
      refAcl: readonly CatalogGrantInfo[],
    ): readonly string[] => {
      const out: VerifyDiagnostic[] = [];
      compareExplicitAcls({
        kind: "table",
        displayKey: "s.t",
        sqlTarget: "TABLE s.t",
        liveAcl,
        refAcl,
        liveOwner: "appo",
        refOwner: "mig",
        ignoreOwners: true,
        mode: "exact",
        trackedRoles: new Set(["web"]),
        alreadyReportedGrantees: new Set(["mig"]),
        out,
      });
      return out.map((d) => d.message);
    };
    const live = [grant("appo", "SELECT", "appo"), grant("appo", "INSERT", "appo")];
    const ref = [grant("mig", "SELECT", "mig"), grant("mig", "INSERT", "mig")];
    expect(compare(live, ref)).toEqual([]);
    expect(compare(live, [...ref, grant("appo", "SELECT", "mig")])).toEqual([]);
    expect(compare([...live, grant("mig", "SELECT", "appo")], ref)).toEqual([]);
    // Still drift: a privilege the owner lost, and a grant to another role.
    expect(compare(live.slice(0, 1), ref)).toEqual([expect.stringContaining("mig INSERT")]);
    expect(compare([...live, grant("web", "SELECT", "appo")], ref)).toEqual([
      expect.stringContaining("web SELECT"),
    ]);
  });

  it("names the roles that can use a schema the reference does not have", async () => {
    const { all } = await diffAfter(
      `CREATE SCHEMA spare; GRANT USAGE ON SCHEMA spare TO ${OTHER}`,
      {
        mode: "compatible",
        trackedRoles: [APP, OTHER],
      },
    );
    expect(all.filter((d) => d.code === "EXTRA_SCHEMA")).toEqual([
      expect.objectContaining({
        severity: "error",
        message: expect.stringContaining(`can be used by ${OTHER}`),
        remediationSql: `REVOKE ALL ON SCHEMA "spare" FROM "${OTHER}";`,
      }),
    ]);
  });
});

describe("one catalog session per side (PARN-P1-01)", () => {
  const CAPS_SQL = "pg_catalog.current_setting('server_version_num')";
  const SESSION_BEGIN = "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY";

  /** Every query a leased connection ran, in order. */
  interface RecordedLease {
    readonly queries: string[];
  }

  /** `inner`, recording each lease's queries and running `after` once each query returns. */
  function recordingDriver(
    inner: PgDriver,
    after?: (sql: string) => Promise<void>,
  ): { readonly driver: PgDriver; readonly leases: readonly RecordedLease[] } {
    const leases: RecordedLease[] = [];
    const driver: PgDriver = {
      connect: async () => {
        const conn = await inner.connect();
        const lease: RecordedLease = { queries: [] };
        leases.push(lease);
        const leased: PgLeasedConnection = {
          query: async <TRow = Record<string, unknown>>(
            sql: string,
            params?: readonly unknown[],
          ) => {
            lease.queries.push(sql);
            const res = await conn.query<TRow>(sql, params);
            await after?.(sql);
            return res;
          },
          release: (destroy?: boolean) => conn.release(destroy),
        };
        return leased;
      },
      query: (sql, params) => inner.query(sql, params),
      close: () => inner.close(),
    };
    return { driver, leases };
  }

  /** A borrowed connection recording its queries into `log`. */
  function recordingConnection(conn: PgConnection, log: string[]): PgConnection {
    return {
      query: async <TRow = Record<string, unknown>>(sql: string, params?: readonly unknown[]) => {
        log.push(sql);
        return conn.query<TRow>(sql, params);
      },
    };
  }

  const count = (queries: readonly string[], needle: string): number =>
    queries.filter((q) => q.includes(needle)).length;

  it("reads the reference's roles and catalog in one snapshot, even when it changes in between", async () => {
    const refAdmin = connect(`${P}_ref`);
    let fired = false;
    // Commit a change on the reference once its role discovery has read memberships, i.e.
    // after discovery and before introspection. A comment is read by plain SQL under the
    // transaction snapshot (privilege functions such as has_table_privilege always consult the
    // latest catalog state, whatever the isolation level).
    const { driver, leases } = recordingDriver(reference, async (sql) => {
      if (fired || !sql.includes("pg_auth_members")) return;
      fired = true;
      await refAdmin.query("COMMENT ON TABLE shop.ledger IS 'committed mid-diff'");
    });
    const conn = await live.connect();
    try {
      await conn.query("BEGIN ISOLATION LEVEL REPEATABLE READ");
      const report = await verifyAgainstReference(
        conn as PgConnection,
        { kind: "driver", driver },
        { checkRuntimeContract: "never" },
      );
      expect(fired).toBe(true);
      // The change is committed and visible to any later snapshot of the reference...
      const later = await refAdmin.query<{ readonly comment: string | null }>(
        "SELECT pg_catalog.obj_description('shop.ledger'::regclass, 'pg_class') AS comment",
      );
      expect(later.rows[0]?.comment).toBe("committed mid-diff");
      // ...but discovery and introspection share the session whose snapshot predates it, so
      // the identical databases still compare clean (a second session would see the comment
      // and report TABLE_COMMENT_DRIFT).
      expect(
        report.diagnostics.filter((d) => d.object.includes(P) || d.object.includes("shop.ledger")),
      ).toEqual([]);
      const sessions = leases.filter((l) => l.queries.includes(SESSION_BEGIN));
      const collecting = sessions.filter((l) => count(l.queries, "pg_auth_members") > 0);
      expect(collecting).toHaveLength(1);
      expect(count(collecting[0]?.queries ?? [], "pg_db_role_setting")).toBeGreaterThan(0);
    } finally {
      await conn.query("ROLLBACK");
      conn.release();
      await refAdmin.query("COMMENT ON TABLE shop.ledger IS NULL");
      await refAdmin.close();
    }
  });

  it("reads capabilities and kernel role facts once per session connection", async () => {
    const run = async (allowNonRepeatableSnapshot: boolean) => {
      const { driver, leases } = recordingDriver(reference);
      const liveLog: string[] = [];
      const conn = await live.connect();
      try {
        await conn.query("BEGIN ISOLATION LEVEL REPEATABLE READ");
        const report = await verifyAgainstReference(
          recordingConnection(conn as PgConnection, liveLog),
          { kind: "driver", driver },
          { checkRuntimeContract: "always", allowNonRepeatableSnapshot },
        );
        return { report, refQueries: leases.flatMap((l) => l.queries), leases, liveLog };
      } finally {
        await conn.query("ROLLBACK");
        conn.release();
      }
    };

    const coherent = await run(false);
    // Reference: the version preflight session, then ONE catalog session for everything else.
    const refSessions = coherent.leases.filter((l) => l.queries.includes(SESSION_BEGIN));
    expect(refSessions).toHaveLength(2);
    expect(count(coherent.refQueries, CAPS_SQL)).toBe(2);
    // Live: the version preflight, then one read shared by discovery, introspection and the
    // runtime contract, which reuses the role and TEMP facts introspection already read.
    expect(count(coherent.liveLog, CAPS_SQL)).toBe(2);
    expect(count(coherent.liveLog, "AS role_config")).toBe(0);
    expect(count(coherent.liveLog, "AS web_temp")).toBe(0);
    // Database settings and TEMP grants come from one query per side.
    expect(count(coherent.liveLog, "s.setrole = 0")).toBe(1);
    expect(count(coherent.refQueries, "s.setrole = 0")).toBe(1);

    // Outside a REPEATABLE READ guarantee the contract reads the facts itself, and finds the same.
    const standalone = await run(true);
    expect(count(standalone.liveLog, "AS role_config")).toBe(1);
    expect(count(standalone.liveLog, "AS web_temp")).toBe(1);
    const kernelFindings = (diags: readonly VerifyDiagnostic[]) =>
      diags
        .filter((d) => d.code.startsWith("KERNEL_"))
        .map((d) => `${d.code} ${d.object} ${d.message}`)
        .sort();
    expect(kernelFindings(coherent.report.diagnostics)).toEqual(
      kernelFindings(standalone.report.diagnostics),
    );
    // CREATE DATABASE grants TEMP to PUBLIC, which only the reused TEMP facts can report here.
    expect(kernelFindings(coherent.report.diagnostics)).toEqual(
      expect.arrayContaining([
        expect.stringMatching(/^KERNEL_DATABASE_TEMP_GRANT database:temp:public /),
      ]),
    );
    expect(coherent.liveLog.length).toBeLessThan(standalone.liveLog.length);
  });
});

describe("partition ancestry and sub-partition routing (H02 / PERF-P2-04)", () => {
  const part = (
    name: string,
    parent: string,
    extra?: Partial<CatalogPartitionInfo>,
  ): CatalogPartitionInfo => ({
    schema: "public",
    name,
    parentSchema: "public",
    parentName: parent,
    rlsEnabled: true,
    rlsForced: true,
    directAppGrants: [],
    ...extra,
  });
  const byKey = (parts: readonly CatalogPartitionInfo[]) =>
    new Map(parts.map((p) => [tupleKey(p.schema, p.name), p]));
  const key = (name: string) => tupleKey("public", name);

  it("maps each live-only partition to its nearest matched ancestor in one pass", () => {
    const chain = Array.from({ length: 300 }, (_, i) =>
      part(`deep_${i}`, i === 0 ? "events" : `deep_${i - 1}`),
    );
    const live = byKey([
      part("events_p0", "events"),
      part("under_ref", "events_p0"),
      ...chain,
      // A cycle, a chain into it, and a partition whose parent is unknown: none reach a root.
      part("cyc_a", "cyc_b"),
      part("cyc_b", "cyc_a"),
      part("into_cyc", "cyc_a"),
      part("orphan", "nowhere"),
    ]);
    const ref = byKey([part("events_p0", "events")]);
    const ancestors = resolveExtraPartitionAncestors(live, ref, new Set([key("events")]));
    expect(ancestors.get(key("under_ref"))).toBe(key("events_p0"));
    for (const p of chain) expect(ancestors.get(key(p.name))).toBe(key("events"));
    for (const name of ["events_p0", "cyc_a", "cyc_b", "into_cyc", "orphan"]) {
      expect(ancestors.has(key(name))).toBe(false);
    }
    expect(ancestors.size).toBe(chain.length + 1);
  });

  /** `events` partitioned by LIST on both sides; `live` adds `extraParts` under it. */
  function snapshots(extraParts: readonly CatalogPartitionInfo[]): {
    readonly live: CatalogSnapshot;
    readonly ref: CatalogSnapshot;
  } {
    const base: CatalogSnapshot = {
      serverVersionNum: 180000,
      schemas: ["public"],
      runtimeRoles: [],
      tables: [
        {
          schema: "public",
          name: "events",
          owner: "events_owner",
          rlsEnabled: true,
          rlsForced: true,
          hasPublicGrants: false,
          comment: null,
          isPartitioned: true,
          partitionKey: "LIST (kind)",
        },
      ],
      partitions: [part("events_p0", "events", { partitionBound: "FOR VALUES IN ('a')" })],
      views: [],
      matviews: [],
      columns: [],
      policies: [],
      constraints: [],
      indexes: [],
      triggers: [],
      roles: [],
      runtimeMemberships: [],
      functions: [],
      defaultAcls: [],
      parameterAcls: [],
      privileges: { schemaCreate: {}, tablePrivs: {}, columnPrivs: {}, anyColumnPrivs: {} },
    };
    return { live: { ...base, partitions: [...base.partitions, ...extraParts] }, ref: base };
  }
  const nestedDefaults = (depth: number, leaf: boolean): CatalogPartitionInfo[] =>
    Array.from({ length: depth }, (_, i) =>
      part(`dflt_${i}`, i === 0 ? "events" : `dflt_${i - 1}`, {
        partitionBound: "DEFAULT",
        ...(i < depth - 1 || !leaf
          ? {
              isPartitioned: true,
              partitionKey: "LIST (kind)",
              partitionStrategy: "l" as const,
              hasPartitionExpressions: false,
            }
          : {}),
      }),
    );
  const codesFor = (live: CatalogSnapshot, ref: CatalogSnapshot, code: string) =>
    diffCatalogSnapshots(live, ref, { mode: "compatible" })
      .diagnostics.filter((d) => d.code === code)
      .map((d) => d.object)
      .sort();

  it("accepts a deep chain of nested DEFAULT sub-partitions ending in a leaf", () => {
    const { live, ref } = snapshots(nestedDefaults(120, true));
    const started = performance.now();
    expect(codesFor(live, ref, "INCOMPATIBLE_EXTRA_SUBPARTITION")).toEqual([]);
    expect(codesFor(live, ref, "EXTRA_PARTITION")).toHaveLength(120);
    expect(performance.now() - started).toBeLessThan(1000);
  });

  it("rejects every level of a nested DEFAULT chain whose bottom has no leaf", () => {
    const chain = nestedDefaults(40, false);
    const { live, ref } = snapshots(chain);
    expect(codesFor(live, ref, "INCOMPATIBLE_EXTRA_SUBPARTITION")).toEqual(
      chain.map((p) => `partition:public.${p.name}`).sort(),
    );
  });

  it("ignores cyclic and orphaned live partitions instead of walking them forever", () => {
    const { live, ref } = snapshots([
      part("cyc_a", "cyc_b", {
        isPartitioned: true,
        partitionStrategy: "l",
        partitionBound: "DEFAULT",
      }),
      part("cyc_b", "cyc_a", {
        isPartitioned: true,
        partitionStrategy: "l",
        partitionBound: "DEFAULT",
      }),
      part("orphan", "nowhere", { isPartitioned: true, partitionStrategy: "l" }),
    ]);
    expect(codesFor(live, ref, "INCOMPATIBLE_EXTRA_SUBPARTITION")).toEqual([]);
  });

  it("treats a partition constraint, index, or trigger without inheritance metadata as local", () => {
    const { live, ref } = snapshots([
      part("local_p", "events", { partitionBound: "FOR VALUES IN ('b')" }),
    ]);
    const withLocals: CatalogSnapshot = {
      ...live,
      constraints: [
        {
          schema: "public",
          table: "local_p",
          name: "local_chk",
          type: "c",
          validated: true,
          enforced: true,
          deferrable: false,
          initDeferred: false,
          deleteAction: " ",
          columns: [],
          refSchema: null,
          refTable: null,
          refColumns: [],
          definition: "CHECK (true)",
        },
      ],
      indexes: [
        {
          schema: "public",
          table: "local_p",
          name: "local_uq",
          valid: true,
          ready: true,
          unique: true,
          method: "btree",
          columns: ["kind"],
          predicate: null,
          definition: "CREATE UNIQUE INDEX local_uq ON public.local_p USING btree (kind)",
        },
      ],
      triggers: [
        {
          schema: "public",
          table: "local_p",
          name: "local_trg",
          enabled: "O",
          deferrable: false,
          initDeferred: false,
          isConstraintTrigger: false,
          timing: "BEFORE",
          level: "ROW",
          events: ["INSERT"],
          newTable: null,
          oldTable: null,
          functionName: "public.f",
        },
      ],
    };
    expect(codesFor(withLocals, ref, "INCOMPATIBLE_EXTRA_CONSTRAINT")).toEqual([
      "constraint:public.local_p.local_chk",
    ]);
    expect(codesFor(withLocals, ref, "INCOMPATIBLE_EXTRA_UNIQUE_INDEX")).toEqual([
      "index:public.local_p.local_uq",
    ]);
    expect(codesFor(withLocals, ref, "INCOMPATIBLE_EXTRA_TRIGGER")).toEqual([
      "trigger:public.local_p.local_trg",
    ]);
    // Explicit inheritance metadata clears all three.
    const inherited: CatalogSnapshot = {
      ...withLocals,
      constraints: withLocals.constraints.map((c) => ({ ...c, isLocal: false })),
      indexes: withLocals.indexes.map((i) => ({ ...i, isPartitionInherited: true })),
    };
    expect(codesFor(inherited, ref, "INCOMPATIBLE_EXTRA_CONSTRAINT")).toEqual([]);
    expect(codesFor(inherited, ref, "INCOMPATIBLE_EXTRA_UNIQUE_INDEX")).toEqual([]);
  });
});
