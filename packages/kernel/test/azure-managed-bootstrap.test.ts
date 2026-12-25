/**
 * Core invariant: Azure Database for PostgreSQL Flexible Server role constraints
 * (`azuresu` hidden platform superuser, `azure_pg_admin` non-superuser server admin,
 * `public` owned by `pg_database_owner`) work cleanly and idempotently across
 * PostgreSQL 15–19 with `emitBootstrapSql()`, `verifyRuntimeContract()`,
 * `verifyAgainstReference()`, and `auditLiveDatabase()` — both when
 * `azure_pg_admin` lacks `BYPASSRLS` (pre-provisioned roles) and when it holds
 * `BYPASSRLS`.
 */

import {
  buildConnectionUrl,
  createPgDriver,
  type PgClusterHandle,
  type PgDriver,
  withPgCluster,
} from "@pgcanon/pgtest";
import {
  auditLiveDatabase,
  emitBootstrapSql,
  verifyAgainstReference,
  verifyRuntimeContract,
} from "@pgcanon/verify";
import { describe, expect, it } from "vitest";

const PLATFORM_SU = "azuresu";
const PLATFORM_SU_PW = "azuresu_pw";
const AZURE_ADMIN = "azure_pg_admin";
const AZURE_ADMIN_PW = "azure_admin_pw";

const OWNERS = [
  "audit_writer",
  "invariant_owner",
  "migrator",
  "purge_owner",
  "retention_owner",
  "search_owner",
];
const ALL_KERNEL_ROLES = [...OWNERS, "app_web", "app_worker"];

async function readPublicSchemaState(driver: PgDriver) {
  const res = await driver.query<{ readonly owner: string; readonly acl: string | null }>(
    `SELECT pg_catalog.pg_get_userbyid(nspowner)::text AS owner, nspacl::text AS acl
       FROM pg_catalog.pg_namespace
      WHERE nspname = 'public'`,
  );
  return res.rows[0];
}

async function readAdminMemberships(driver: PgDriver) {
  const res = await driver.query<{ readonly rolname: string; readonly grants: string }>(
    `SELECT r.rolname,
            (SELECT count(*)::text FROM pg_catalog.pg_auth_members m WHERE m.roleid = r.oid) AS grants
       FROM pg_catalog.pg_roles r
      WHERE r.rolname = ANY($1::name[])
        AND pg_catalog.pg_has_role($2::text, r.oid, 'USAGE')
      ORDER BY r.rolname`,
    [ALL_KERNEL_ROLES, AZURE_ADMIN],
  );
  return res.rows;
}

async function cleanupAzureFixture(
  cluster: PgClusterHandle,
  dbs: readonly string[],
): Promise<void> {
  const root = createPgDriver({ connectionString: cluster.adminUrl, max: 1 });
  try {
    for (const db of dbs) {
      await root.query(`DROP DATABASE IF EXISTS ${db} WITH (FORCE)`);
    }
    for (const role of [...ALL_KERNEL_ROLES, AZURE_ADMIN, PLATFORM_SU]) {
      await root.query(`DROP ROLE IF EXISTS ${role}`);
    }
  } finally {
    await root.close();
  }
}

// Kernel roles are cluster-wide and this creates and drops them, so it needs a cluster of its
// own: one it boots, or an external one that `pnpm test:compat` declares untouched.
const external = process.env["PGCANON_TEST_ADMIN_URL"] !== undefined;
describe.skipIf(external && process.env["PGCANON_TEST_PRISTINE"] === undefined)(
  "Azure Database for PostgreSQL restricted-role bootstrap",
  () => {
    it("supports azure_pg_admin without BYPASSRLS using pre-provisioned roles", async () => {
      await withPgCluster(async (cluster) => {
        const root = createPgDriver({ connectionString: cluster.adminUrl, max: 1 });
        const liveDbName = "azure_restricted_live";
        const refDbName = "azure_restricted_ref";
        let azuresu: PgDriver | undefined;
        let liveAdmin: PgDriver | undefined;
        let refAdmin: PgDriver | undefined;

        const bootstrap = emitBootstrapSql({
          tableSchema: "app",
          managePublicSchema: false,
          createRoles: false,
          pinRoleSettings: false,
          allowSearchOwnerBypassRls: false,
        });

        try {
          await root.query(
            `CREATE ROLE ${PLATFORM_SU} LOGIN SUPERUSER PASSWORD '${PLATFORM_SU_PW}'`,
          );
          azuresu = createPgDriver({
            connectionString: buildConnectionUrl(cluster.adminUrl, {
              user: PLATFORM_SU,
              password: PLATFORM_SU_PW,
            }),
            max: 1,
          });
          await azuresu.query(
            `CREATE ROLE ${AZURE_ADMIN} LOGIN NOSUPERUSER CREATEROLE CREATEDB NOBYPASSRLS PASSWORD '${AZURE_ADMIN_PW}'`,
          );
          await azuresu.query(`
            CREATE ROLE migrator LOGIN NOBYPASSRLS;
            CREATE ROLE app_web LOGIN NOBYPASSRLS;
            CREATE ROLE app_worker LOGIN NOBYPASSRLS;
            CREATE ROLE invariant_owner NOLOGIN NOBYPASSRLS;
            CREATE ROLE audit_writer NOLOGIN NOBYPASSRLS;
            CREATE ROLE retention_owner NOLOGIN NOBYPASSRLS;
            CREATE ROLE purge_owner NOLOGIN NOBYPASSRLS;
            CREATE ROLE search_owner NOLOGIN NOBYPASSRLS;
            GRANT ${OWNERS.join(", ")} TO ${AZURE_ADMIN};
          `);
          await azuresu.query(`CREATE DATABASE ${liveDbName} OWNER ${AZURE_ADMIN}`);
          await azuresu.query(`CREATE DATABASE ${refDbName} OWNER ${AZURE_ADMIN}`);

          liveAdmin = createPgDriver({
            connectionString: buildConnectionUrl(cluster.adminUrl, {
              database: liveDbName,
              user: AZURE_ADMIN,
              password: AZURE_ADMIN_PW,
            }),
            max: 1,
          });
          refAdmin = createPgDriver({
            connectionString: buildConnectionUrl(cluster.adminUrl, {
              database: refDbName,
              user: AZURE_ADMIN,
              password: AZURE_ADMIN_PW,
            }),
            max: 1,
          });

          const publicBefore = await readPublicSchemaState(liveAdmin);
          expect(publicBefore?.owner).toBe("pg_database_owner");

          await liveAdmin.query(bootstrap);
          const firstMemberships = await readAdminMemberships(liveAdmin);
          expect(firstMemberships.map((r) => r.rolname)).toEqual(OWNERS);

          // Idempotent re-run leaves memberships and `public` schema untouched.
          await liveAdmin.query(bootstrap);
          expect(await readAdminMemberships(liveAdmin)).toEqual(firstMemberships);
          expect(await readPublicSchemaState(liveAdmin)).toEqual(publicBefore);

          await refAdmin.query(bootstrap);

          const contract = {
            tableSchema: "app",
            pinRoleSettings: false,
            expectSearchOwnerBypassRls: false,
            expectMigratorBypassRls: false,
          };
          const okContract = await verifyRuntimeContract(liveAdmin, {
            ...contract,
            allowedRoleMembers: [AZURE_ADMIN],
          });
          expect(okContract.diagnostics.filter((d) => d.severity === "error")).toEqual([]);

          const strictContract = await verifyRuntimeContract(liveAdmin, contract);
          expect(strictContract.diagnostics.map((d) => d.code)).toContain(
            "KERNEL_SECRET_OWNER_MEMBERSHIP",
          );

          const diffReport = await verifyAgainstReference(
            liveAdmin,
            { kind: "driver", driver: refAdmin },
            {
              allowSameCluster: true,
              ignoreOwners: true,
              checkRuntimeContract: {
                ...contract,
                allowedRoleMembers: [AZURE_ADMIN],
              },
            },
          );
          expect(diffReport.errors).toEqual([]);

          const auditReport = await auditLiveDatabase(liveAdmin);
          expect(auditReport.ok).toBe(true);
          expect(auditReport.errors).toEqual([]);
          expect(
            auditReport.warnings.filter(
              (w) => w.code === "AUDIT_PGCANON_SECRET_TABLE" && !w.message.includes(AZURE_ADMIN),
            ),
          ).toEqual([]);
        } finally {
          await Promise.allSettled([
            liveAdmin?.close(),
            refAdmin?.close(),
            azuresu?.close(),
            root.close(),
          ]);
          await cleanupAzureFixture(cluster, [liveDbName, refDbName]);
        }
      });
    }, 60_000);

    it("supports azure_pg_admin with BYPASSRLS creating roles itself", async () => {
      await withPgCluster(async (cluster) => {
        const root = createPgDriver({ connectionString: cluster.adminUrl, max: 1 });
        const liveDbName = "azure_bypass_live";
        const refDbName = "azure_bypass_ref";
        let azuresu: PgDriver | undefined;
        let liveAdmin: PgDriver | undefined;
        let refAdmin: PgDriver | undefined;

        const bootstrap = emitBootstrapSql({
          tableSchema: "app",
          managePublicSchema: false,
          allowSearchOwnerBypassRls: false,
        });

        try {
          await root.query(
            `CREATE ROLE ${PLATFORM_SU} LOGIN SUPERUSER PASSWORD '${PLATFORM_SU_PW}'`,
          );
          azuresu = createPgDriver({
            connectionString: buildConnectionUrl(cluster.adminUrl, {
              user: PLATFORM_SU,
              password: PLATFORM_SU_PW,
            }),
            max: 1,
          });
          await azuresu.query(
            `CREATE ROLE ${AZURE_ADMIN} LOGIN NOSUPERUSER CREATEROLE CREATEDB BYPASSRLS PASSWORD '${AZURE_ADMIN_PW}'`,
          );
          await azuresu.query(`CREATE DATABASE ${liveDbName} OWNER ${AZURE_ADMIN}`);
          await azuresu.query(`CREATE DATABASE ${refDbName} OWNER ${AZURE_ADMIN}`);

          liveAdmin = createPgDriver({
            connectionString: buildConnectionUrl(cluster.adminUrl, {
              database: liveDbName,
              user: AZURE_ADMIN,
              password: AZURE_ADMIN_PW,
            }),
            max: 1,
          });
          refAdmin = createPgDriver({
            connectionString: buildConnectionUrl(cluster.adminUrl, {
              database: refDbName,
              user: AZURE_ADMIN,
              password: AZURE_ADMIN_PW,
            }),
            max: 1,
          });

          const publicBefore = await readPublicSchemaState(liveAdmin);
          expect(publicBefore?.owner).toBe("pg_database_owner");

          if (cluster.serverVersionNum < 160_000) {
            // Before PG 16 only a superuser can create a BYPASSRLS role unless the host permits it.
            await expect(liveAdmin.query(bootstrap)).rejects.toMatchObject({ code: "42501" });
            await azuresu.query("CREATE ROLE migrator LOGIN BYPASSRLS");
          }

          await liveAdmin.query(bootstrap);
          const firstMemberships = await readAdminMemberships(liveAdmin);
          expect(firstMemberships.map((r) => r.rolname)).toEqual(OWNERS);

          await liveAdmin.query(bootstrap);
          expect(await readAdminMemberships(liveAdmin)).toEqual(firstMemberships);
          expect(await readPublicSchemaState(liveAdmin)).toEqual(publicBefore);

          await refAdmin.query(bootstrap);

          const contract = {
            tableSchema: "app",
            expectSearchOwnerBypassRls: false,
          };
          const okContract = await verifyRuntimeContract(liveAdmin, {
            ...contract,
            allowedRoleMembers: [AZURE_ADMIN],
          });
          expect(okContract.diagnostics.filter((d) => d.severity === "error")).toEqual([]);

          const strictContract = await verifyRuntimeContract(liveAdmin, contract);
          expect(strictContract.diagnostics.map((d) => d.code)).toContain(
            "KERNEL_SECRET_OWNER_MEMBERSHIP",
          );

          const diffReport = await verifyAgainstReference(
            liveAdmin,
            { kind: "driver", driver: refAdmin },
            {
              allowSameCluster: true,
              ignoreOwners: true,
              checkRuntimeContract: {
                ...contract,
                allowedRoleMembers: [AZURE_ADMIN],
              },
            },
          );
          expect(diffReport.errors).toEqual([]);

          const auditReport = await auditLiveDatabase(liveAdmin);
          expect(auditReport.ok).toBe(true);
          expect(auditReport.errors).toEqual([]);
          expect(
            auditReport.warnings.filter(
              (w) => w.code === "AUDIT_PGCANON_SECRET_TABLE" && !w.message.includes(AZURE_ADMIN),
            ),
          ).toEqual([]);
        } finally {
          await Promise.allSettled([
            liveAdmin?.close(),
            refAdmin?.close(),
            azuresu?.close(),
            root.close(),
          ]);
          await cleanupAzureFixture(cluster, [liveDbName, refDbName]);
        }
      });
    }, 60_000);
  },
);
