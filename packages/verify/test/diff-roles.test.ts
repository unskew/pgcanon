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
  type VerifyDiagnostic,
} from "@pgcanon/core";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";
import { type VerifyAgainstReferenceOptions, verifyAgainstReference } from "../src/index.js";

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
