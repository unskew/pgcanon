/**
 * Core invariant: `emitBootstrapSql()` + `emitTenantEntrySql()` work on a database that
 * existed before pgcanon, whose tables and schemas belong to the application's own role
 * and not to `migrator`: for a superuser and for a managed-host admin, first run and re-run.
 * What cannot work is refused with the reason, before anything is created.
 */

import {
  buildConnectionUrl,
  createPgDriver,
  type PgClusterHandle,
  type PgDriver,
  withPgCluster,
} from "@pgcanon/pgtest";
import { emitBootstrapSql, emitTenantEntrySql, verifyRuntimeContract } from "@pgcanon/verify";
import { describe, expect, it } from "vitest";

const TENANT = "11111111-1111-4111-8111-111111111111";
const USER = "22222222-2222-4222-8222-222222222222";
const ADMIN = "acme_admin";
const PASSWORD = "acme_admin_pw";
const KERNEL_ROLES = [
  "audit_writer",
  "invariant_owner",
  "migrator",
  "purge_owner",
  "retention_owner",
  "search_owner",
  "app_web",
  "app_worker",
];

const LOCKED_PUBLIC =
  "ALTER SCHEMA public OWNER TO acme_owner; REVOKE ALL ON SCHEMA public FROM PUBLIC;";

function applicationSql(schema: string, owner = "acme_owner"): string {
  return `
    SET ROLE ${owner};
    CREATE TABLE ${schema}.tenants (id uuid PRIMARY KEY);
    CREATE TABLE ${schema}.users (id uuid PRIMARY KEY);
    CREATE TABLE ${schema}.tenant_members (
      tenant_id uuid REFERENCES ${schema}.tenants, user_id uuid REFERENCES ${schema}.users,
      role text NOT NULL, PRIMARY KEY (tenant_id, user_id));
    INSERT INTO ${schema}.tenants VALUES ('${TENANT}');
    INSERT INTO ${schema}.users VALUES ('${USER}');
    INSERT INTO ${schema}.tenant_members VALUES ('${TENANT}', '${USER}', 'owner');
    ALTER TABLE ${schema}.tenants ENABLE ROW LEVEL SECURITY;
    ALTER TABLE ${schema}.tenants FORCE ROW LEVEL SECURITY;
    ALTER TABLE ${schema}.users ENABLE ROW LEVEL SECURITY;
    ALTER TABLE ${schema}.users FORCE ROW LEVEL SECURITY;
    ALTER TABLE ${schema}.tenant_members ENABLE ROW LEVEL SECURITY;
    ALTER TABLE ${schema}.tenant_members FORCE ROW LEVEL SECURITY;
    RESET ROLE;`;
}

function bootstrapSql(schema: string, tableSchema = "app"): string {
  const tenantsTable = `${schema}.tenants`;
  return [
    emitBootstrapSql({
      tableSchema,
      managePublicSchema: false,
      allowSearchOwnerBypassRls: false,
      tenantsTable,
    }),
    emitTenantEntrySql({
      tenantsTable,
      usersTable: `${schema}.users`,
      membersTable: `${schema}.tenant_members`,
    }),
  ].join("\n");
}

interface World {
  readonly root: PgDriver;
  readonly inDatabase: (
    setupSql: string,
    body: (dbs: { readonly superuser: PgDriver; readonly admin: PgDriver }) => Promise<void>,
  ) => Promise<void>;
}

async function openWorld(cluster: PgClusterHandle): Promise<World> {
  const root = createPgDriver({ connectionString: cluster.adminUrl, max: 1 });
  await root.query(`
    CREATE ROLE acme_owner;
    CREATE ROLE outside_owner;
    CREATE ROLE ${ADMIN} LOGIN NOSUPERUSER CREATEROLE BYPASSRLS PASSWORD '${PASSWORD}';
    GRANT acme_owner TO ${ADMIN};`);
  if (cluster.serverVersionNum < 160_000) {
    // Before 16 only a superuser can create a BYPASSRLS role.
    await root.query("CREATE ROLE migrator LOGIN BYPASSRLS");
  }
  let count = 0;
  return {
    root,
    async inDatabase(setupSql, body) {
      count += 1;
      const database = `existing_${count}`;
      await root.query(`CREATE DATABASE ${database} OWNER ${ADMIN}`);
      const url = buildConnectionUrl(cluster.adminUrl, { database });
      const superuser = createPgDriver({ connectionString: url, max: 1 });
      const admin = createPgDriver({
        connectionString: buildConnectionUrl(url, { user: ADMIN, password: PASSWORD }),
        max: 1,
      });
      try {
        await superuser.query(setupSql);
        await body({ superuser, admin });
      } finally {
        await admin.close();
        await superuser.close();
        await root.query(`DROP DATABASE ${database} WITH (FORCE)`);
      }
    },
  };
}

async function closeWorld({ root }: World): Promise<void> {
  // Dependency order: the admin granted the memberships and owns nothing else now.
  for (const role of [...KERNEL_ROLES, ADMIN, "acme_owner", "outside_owner"]) {
    await root.query(`DROP ROLE IF EXISTS ${role}`);
  }
  await root.close();
}

async function expectWorkingScopes(superuser: PgDriver): Promise<void> {
  const calls = [
    ["app_web", `app.enter_tenant_user('${TENANT}', '${USER}', ARRAY['owner'])`],
    ["app_web", `app.enter_user('${USER}')`],
    ["app_worker", `app.issue_system_audit('${TENANT}', 'job:test', 'existing database')`],
  ] as const;
  for (const [role, call] of calls) {
    await superuser.query(
      `BEGIN; SET SESSION AUTHORIZATION ${role}; SELECT * FROM ${call}; COMMIT; RESET SESSION AUTHORIZATION`,
    );
  }
  const report = await verifyRuntimeContract(superuser, {
    tableSchema: "app",
    expectSearchOwnerBypassRls: false,
    allowedRoleMembers: [ADMIN],
  });
  expect(report.diagnostics.filter((d) => d.severity === "error")).toEqual([]);
}

const refusal = (sql: string, driver: PgDriver) =>
  driver.query(sql).then(
    () => ({ code: "accepted" }),
    (e: { readonly code: string; readonly message: string; readonly hint?: string }) => ({
      code: e.code,
      message: e.message,
      hint: e.hint,
    }),
  );

// The kernel roles are cluster-wide and this creates and drops them, so it needs a cluster of
// its own: one it boots, or an external one that `pnpm test:compat` declares untouched.
const external = process.env["PGCANON_TEST_ADMIN_URL"] !== undefined;
describe.skipIf(external && process.env["PGCANON_TEST_PRISTINE"] !== "1")(
  "bootstrap on a database that existed before pgcanon",
  () => {
    it("acts as the role that owns each application table and schema", async () => {
      await withPgCluster(async (cluster) => {
        const world = await openWorld(cluster);
        try {
          const shapes = [
            { schema: "public", setup: LOCKED_PUBLIC },
            { schema: "acme", setup: "CREATE SCHEMA acme AUTHORIZATION acme_owner;" },
            { schema: "app", setup: "CREATE SCHEMA app AUTHORIZATION acme_owner;" },
          ];
          // The admin goes first: on 16+ it can only use kernel roles it created itself.
          for (const as of ["admin", "superuser"] as const) {
            for (const { schema, setup } of shapes) {
              await world.inDatabase(setup + applicationSql(schema), async (dbs) => {
                await dbs[as].query(bootstrapSql(schema));
                // The state 0.2.2 left behind for tables outside `public` and `app`.
                await dbs.superuser.query(
                  `ALTER FUNCTION app.enter_worker(text) OWNER TO ${ADMIN}`,
                );
                await dbs[as].query(bootstrapSql(schema));
                await expectWorkingScopes(dbs.superuser);
                const owners = await dbs.superuser.query(
                  `SELECT DISTINCT pg_get_userbyid(relowner)::text AS owner FROM pg_class
                    WHERE oid IN ('${schema}.tenants'::regclass, '${schema}.users'::regclass)`,
                );
                expect(owners.rows).toEqual([{ owner: "acme_owner" }]);
              });
            }
          }

          // `--no-manage-public` leaves an ordinary `public` exactly as it was.
          await world.inDatabase(
            `GRANT CREATE ON SCHEMA public TO acme_owner;${applicationSql("public")}`,
            async ({ superuser }) => {
              const acl = "SELECT nspacl::text AS acl FROM pg_namespace WHERE nspname = 'public'";
              const before = (await superuser.query(acl)).rows;
              await superuser.query(bootstrapSql("public"));
              expect((await superuser.query(acl)).rows).toEqual(before);
              await expectWorkingScopes(superuser);
            },
          );
        } finally {
          await closeWorld(world);
        }
      });
    }, 60_000);

    it("refuses what it cannot do, says how to fix it, and creates nothing", async () => {
      await withPgCluster(async (cluster) => {
        const world = await openWorld(cluster);
        const createdNothing = async (driver: PgDriver) =>
          expect((await driver.query("SELECT to_regnamespace('app')::text AS app")).rows).toEqual([
            { app: null },
          ]);
        try {
          await world.inDatabase(
            `CREATE SCHEMA acme AUTHORIZATION outside_owner;${applicationSql("acme", "outside_owner")}`,
            async ({ admin, superuser }) => {
              expect(await refusal(bootstrapSql("acme"), admin)).toEqual({
                code: "42501",
                message: `pgcanon bootstrap must act as role outside_owner, which owns schema acme, but ${ADMIN} is not a member of it`,
                hint: `Run GRANT outside_owner TO ${ADMIN}, or run the bootstrap as a superuser.`,
              });
              await createdNothing(superuser);
            },
          );

          await world.inDatabase(
            `CREATE TABLE public.system_access_log (id uuid, tenant_id uuid, actor text, reason text, occurred_at timestamptz);
             ${"CREATE SCHEMA acme AUTHORIZATION acme_owner;"}${applicationSql("acme")}`,
            async ({ superuser }) => {
              expect(await refusal(bootstrapSql("acme", "public"), superuser)).toEqual({
                code: "42P07",
                message:
                  "public.system_access_log already exists and is not a pgcanon table (missing or different columns: entered_at, xid)",
                hint: "Put the pgcanon tables in another schema: pgcanon bootstrap --table-schema app, or tableSchema in emitBootstrapSql.",
              });
              await createdNothing(superuser);
              await superuser.query(bootstrapSql("acme", "app"));
              await expectWorkingScopes(superuser);
            },
          );

          await world.inDatabase("", async ({ superuser }) => {
            expect(await refusal(bootstrapSql("public"), superuser)).toMatchObject({
              code: "42P01",
              message: "Table public.tenants does not exist",
            });
            await createdNothing(superuser);
          });

          // PG-J11 (dup PG-W16): refuse foreign command_receipts shapes before creating anything.
          const baseReceiptCols = `
            tenant_id uuid NOT NULL,
            id uuid NOT NULL DEFAULT pg_catalog.gen_random_uuid(),
            scope_kind text NOT NULL,
            principal_key text,
            operation text NOT NULL,
            idempotency_key text NOT NULL,
            command_fingerprint text NOT NULL,
            fingerprint_version integer NOT NULL,
            outcome_schema_version integer NOT NULL,
            outcome_json jsonb NOT NULL,
            created_at timestamptz NOT NULL DEFAULT pg_catalog.now()`;
          const foreignReceiptCases = [
            {
              name: "view",
              setup: `CREATE VIEW public.command_receipts AS SELECT
                NULL::uuid AS tenant_id, NULL::uuid AS id, NULL::text AS scope_kind,
                NULL::text AS principal_key, NULL::text AS operation, NULL::text AS idempotency_key,
                NULL::text AS command_fingerprint, NULL::int AS fingerprint_version,
                NULL::int AS outcome_schema_version, NULL::jsonb AS outcome_json,
                NULL::timestamptz AS created_at;`,
              expectedMessage: /not a regular table \(relkind=v\)/,
            },
            {
              name: "extra NOT NULL column without default",
              setup: `CREATE TABLE public.command_receipts (${baseReceiptCols}, extra_required text NOT NULL,
                PRIMARY KEY (tenant_id, id),
                CONSTRAINT command_receipts_idempotency_unique UNIQUE NULLS NOT DISTINCT (
                  tenant_id, scope_kind, principal_key, operation, idempotency_key
                ));`,
              expectedMessage: /unexpected NOT NULL column\(s\) without default: extra_required/,
            },
            {
              name: "missing NULLS NOT DISTINCT on unique constraint",
              setup: `CREATE TABLE public.command_receipts (${baseReceiptCols},
                PRIMARY KEY (tenant_id, id),
                CONSTRAINT command_receipts_idempotency_unique UNIQUE (
                  tenant_id, scope_kind, principal_key, operation, idempotency_key
                ));`,
              expectedMessage: /UNIQUE NULLS NOT DISTINCT/,
            },
            {
              name: "missing PRIMARY KEY",
              setup: `CREATE TABLE public.command_receipts (${baseReceiptCols},
                CONSTRAINT command_receipts_idempotency_unique UNIQUE NULLS NOT DISTINCT (
                  tenant_id, scope_kind, principal_key, operation, idempotency_key
                ));`,
              expectedMessage: /missing valid PRIMARY KEY on \(tenant_id, id\)/,
            },
            {
              name: "NOT NULL principal_key",
              setup: `CREATE TABLE public.command_receipts (${baseReceiptCols.replace(
                "principal_key text,",
                "principal_key text NOT NULL,",
              )},
                PRIMARY KEY (tenant_id, id),
                CONSTRAINT command_receipts_idempotency_unique UNIQUE NULLS NOT DISTINCT (
                  tenant_id, scope_kind, principal_key, operation, idempotency_key
                ));`,
              expectedMessage: /principal_key must allow NULL/,
            },
            {
              name: "DEFERRABLE PRIMARY KEY",
              setup: `CREATE TABLE public.command_receipts (${baseReceiptCols},
                PRIMARY KEY (tenant_id, id) DEFERRABLE,
                CONSTRAINT command_receipts_idempotency_unique UNIQUE NULLS NOT DISTINCT (
                  tenant_id, scope_kind, principal_key, operation, idempotency_key
                ));`,
              expectedMessage: /missing valid PRIMARY KEY on \(tenant_id, id\)/,
            },
            {
              name: "DEFERRABLE UNIQUE NULLS NOT DISTINCT",
              setup: `CREATE TABLE public.command_receipts (${baseReceiptCols},
                PRIMARY KEY (tenant_id, id),
                CONSTRAINT command_receipts_idempotency_unique UNIQUE NULLS NOT DISTINCT (
                  tenant_id, scope_kind, principal_key, operation, idempotency_key
                ) DEFERRABLE);`,
              expectedMessage: /UNIQUE NULLS NOT DISTINCT/,
            },
          ];
          for (const tc of foreignReceiptCases) {
            await world.inDatabase(
              `${tc.setup} CREATE SCHEMA acme AUTHORIZATION acme_owner; ${applicationSql("acme")}`,
              async ({ superuser }) => {
                const res = await refusal(bootstrapSql("acme", "public"), superuser);
                expect(res, `${tc.name}: ${JSON.stringify(res)}`).toMatchObject({
                  code: "42P07",
                  message: expect.stringMatching(tc.expectedMessage),
                });
                await createdNothing(superuser);
              },
            );
          }

          // PG-J12: managed public schema preserves USAGE for a separate non-kernel table owner
          // (and succeeds cleanly when tableOwner is already a kernel role like migrator).
          await world.inDatabase(
            `GRANT CREATE ON SCHEMA public TO acme_owner; ${applicationSql("public")}`,
            async ({ superuser }) => {
              const managedPublicSql = [
                emitBootstrapSql({
                  tableSchema: "public",
                  managePublicSchema: true,
                  allowSearchOwnerBypassRls: false,
                  tenantsTable: "public.tenants",
                }),
                emitTenantEntrySql({
                  tenantsTable: "public.tenants",
                  usersTable: "public.users",
                  membersTable: "public.tenant_members",
                }),
              ].join("\n");
              await superuser.query(managedPublicSql);
              const usage = await superuser.query<{ readonly ok: string }>(
                "SELECT pg_catalog.has_schema_privilege('acme_owner', 'public', 'USAGE')::text AS ok",
              );
              expect(usage.rows[0]?.ok).toBe("true");
              const report = await verifyRuntimeContract(superuser, {
                tableSchema: "public",
                expectSearchOwnerBypassRls: false,
              });
              expect(report.diagnostics.filter((d) => d.severity === "error")).toEqual([]);
              // Idempotent re-run when table ownership is mixed / already granted to kernel roles.
              await superuser.query(managedPublicSql);
            },
          );

          // PG-J12 (PG 15+ pg_database_owner): with managePublicSchema: false on a
          // pg_database_owner-owned public schema where PUBLIC USAGE is revoked and acme_owner
          // lacks USAGE, asTableOwnerSql must use RESET ROLE (never SET ROLE pg_database_owner).
          await world.inDatabase(
            `GRANT USAGE, CREATE ON SCHEMA public TO acme_owner;
             ${applicationSql("public")}
             REVOKE ALL ON SCHEMA public FROM PUBLIC, acme_owner;`,
            async ({ superuser }) => {
              const ownerRes = await superuser.query<{ readonly owner: string }>(
                "SELECT pg_catalog.pg_get_userbyid(nspowner)::text AS owner FROM pg_catalog.pg_namespace WHERE nspname = 'public'",
              );
              expect(ownerRes.rows[0]?.owner).toBe("pg_database_owner");
              await superuser.query(bootstrapSql("public", "app"));
              const usage = await superuser.query<{ readonly ok: string }>(
                "SELECT pg_catalog.has_schema_privilege('acme_owner', 'public', 'USAGE')::text AS ok",
              );
              expect(usage.rows[0]?.ok).toBe("true");
              await expectWorkingScopes(superuser);
            },
          );

          // PG-W17: membership table without non-partial unique index on (tenant_id, user_id)
          // is refused at bootstrap time; enter_tenant_user also fails closed with TOO_MANY_ROWS
          // (P0003) if ambiguity ever appears post-bootstrap, while preserving P0002 on missing.
          const badMemberShapes = [
            {
              name: "no unique constraint",
              ddl: "CREATE TABLE acme.tenant_members (tenant_id uuid NOT NULL, user_id uuid NOT NULL, role text NOT NULL);",
            },
            {
              name: "partial unique index",
              ddl: `CREATE TABLE acme.tenant_members (tenant_id uuid NOT NULL, user_id uuid NOT NULL, role text NOT NULL, active boolean NOT NULL DEFAULT true);
                    CREATE UNIQUE INDEX idx_tm_partial ON acme.tenant_members (tenant_id, user_id) WHERE active;`,
            },
            {
              name: "3-column unique constraint",
              ddl: "CREATE TABLE acme.tenant_members (tenant_id uuid NOT NULL, user_id uuid NOT NULL, role text NOT NULL, UNIQUE (tenant_id, user_id, role));",
            },
          ];
          for (const shape of badMemberShapes) {
            await world.inDatabase(
              `CREATE SCHEMA acme AUTHORIZATION acme_owner;
               SET ROLE acme_owner;
               CREATE TABLE acme.tenants (id uuid PRIMARY KEY);
               CREATE TABLE acme.users (id uuid PRIMARY KEY);
               ${shape.ddl}
               RESET ROLE;`,
              async ({ superuser }) => {
                const res = await refusal(bootstrapSql("acme"), superuser);
                expect(res, shape.name).toMatchObject({
                  code: "42P16",
                  message: expect.stringMatching(/unique constraint or index/i),
                });
                await createdNothing(superuser);
              },
            );
          }

          await world.inDatabase(
            `CREATE SCHEMA acme AUTHORIZATION acme_owner;
             SET ROLE acme_owner;
             CREATE TABLE acme.tenants (id uuid PRIMARY KEY);
             CREATE TABLE acme.users (id uuid PRIMARY KEY);
             CREATE TABLE acme.tenant_members (
               "TenantId" uuid REFERENCES acme.tenants,
               account_id uuid REFERENCES acme.users,
               role text NOT NULL,
               CONSTRAINT tm_mixed_uq UNIQUE ("TenantId", account_id)
             );
             INSERT INTO acme.tenants VALUES ('${TENANT}');
             INSERT INTO acme.users VALUES ('${USER}');
             INSERT INTO acme.tenant_members VALUES ('${TENANT}', '${USER}', 'owner');
             RESET ROLE;`,
            async ({ superuser }) => {
              const mixedEntrySql = emitTenantEntrySql({
                tenantsTable: "acme.tenants",
                usersTable: "acme.users",
                membersTable: "acme.tenant_members",
                memberTenantIdColumn: "TenantId",
                memberUserIdColumn: "account_id",
              });
              expect(mixedEntrySql).toContain("ARRAY['TenantId', 'account_id']::text[]");
              const mixedBootstrap = [
                emitBootstrapSql({
                  tableSchema: "app",
                  managePublicSchema: false,
                  allowSearchOwnerBypassRls: false,
                  tenantsTable: "acme.tenants",
                }),
                mixedEntrySql,
              ].join("\n");
              await superuser.query(mixedBootstrap);
              await expectWorkingScopes(superuser);
            },
          );

          // One membership per user: unique on user_id alone cannot give an ambiguous role either.
          await world.inDatabase(
            `CREATE SCHEMA acme AUTHORIZATION acme_owner;
             SET ROLE acme_owner;
             CREATE TABLE acme.tenants (id uuid PRIMARY KEY);
             CREATE TABLE acme.users (id uuid PRIMARY KEY);
             CREATE TABLE acme.tenant_members (
               user_id uuid PRIMARY KEY REFERENCES acme.users,
               tenant_id uuid NOT NULL REFERENCES acme.tenants,
               role text NOT NULL
             );
             INSERT INTO acme.tenants VALUES ('${TENANT}');
             INSERT INTO acme.users VALUES ('${USER}');
             INSERT INTO acme.tenant_members VALUES ('${USER}', '${TENANT}', 'owner');
             RESET ROLE;`,
            async ({ superuser }) => {
              await superuser.query(bootstrapSql("acme"));
              await expectWorkingScopes(superuser);
            },
          );

          await world.inDatabase(
            `CREATE SCHEMA acme AUTHORIZATION acme_owner;
             SET ROLE acme_owner;
             CREATE TABLE acme.tenants (id uuid PRIMARY KEY);
             CREATE TABLE acme.users (id uuid PRIMARY KEY);
             CREATE TABLE acme.tenant_members (
               tenant_id uuid REFERENCES acme.tenants,
               user_id uuid REFERENCES acme.users,
               role text NOT NULL,
               CONSTRAINT tm_rev_uq UNIQUE (user_id, tenant_id)
             );
             INSERT INTO acme.tenants VALUES ('${TENANT}');
             INSERT INTO acme.users VALUES ('${USER}');
             INSERT INTO acme.tenant_members VALUES ('${TENANT}', '${USER}', 'viewer');
             RESET ROLE;`,
            async ({ superuser }) => {
              // Reversed column order (user_id, tenant_id) is valid.
              await superuser.query(bootstrapSql("acme"));
              // Missing membership still raises P0002 'Tenant not found'.
              const missingUser = "33333333-3333-4333-8333-333333333333";
              const missingRes = await refusal(
                `BEGIN; SET SESSION AUTHORIZATION app_web; SELECT * FROM app.enter_tenant_user('${TENANT}', '${missingUser}', NULL); COMMIT;`,
                superuser,
              );
              expect(missingRes).toMatchObject({ code: "P0002", message: "Tenant not found" });
              // If unique constraint is dropped post-bootstrap and duplicate rows exist,
              // SELECT ... INTO STRICT fails closed with P0003 (too_many_rows).
              await superuser.query(
                `ALTER TABLE acme.tenant_members DROP CONSTRAINT tm_rev_uq;
                 INSERT INTO acme.tenant_members VALUES ('${TENANT}', '${USER}', 'admin');`,
              );
              const dupRes = await refusal(
                `BEGIN; SET SESSION AUTHORIZATION app_web; SELECT * FROM app.enter_tenant_user('${TENANT}', '${USER}', NULL); COMMIT;`,
                superuser,
              );
              expect(dupRes.code).toBe("P0003");
            },
          );
        } finally {
          await closeWorld(world);
        }
      });
    }, 60_000);
  },
);
