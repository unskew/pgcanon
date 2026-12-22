/**
 * Core invariant: A managed-host admin (`CREATEROLE BYPASSRLS`, not a superuser)
 * can let `emitBootstrapSql()` create the kernel roles itself, on a fresh cluster
 * and again after an attempt that created the roles but could not act as them.
 */

import { buildConnectionUrl, createPgDriver, withPgCluster } from "@pgcanon/pgtest";
import { emitBootstrapSql, verifyRuntimeContract } from "@pgcanon/verify";
import { describe, expect, it } from "vitest";

const ADMIN = "managed_admin";
const PASSWORD = "managed_admin_pw";
const OWNERS = [
  "audit_writer",
  "invariant_owner",
  "migrator",
  "purge_owner",
  "retention_owner",
  "search_owner",
];

const BOOTSTRAP = emitBootstrapSql({
  tableSchema: "app",
  managePublicSchema: false,
  allowSearchOwnerBypassRls: false,
});

// Kernel roles are cluster-wide and this creates and drops them, so it needs a cluster of its
// own: one it boots, or an external one that `pnpm test:compat` declares untouched.
const external = process.env["PGCANON_TEST_ADMIN_URL"] !== undefined;
describe.skipIf(external && process.env["PGCANON_TEST_PRISTINE"] === undefined)(
  "bootstrap by a non-superuser admin that creates the roles",
  () => {
    it.each([
      { name: "on a fresh cluster", before: "" },
      {
        name: "when it already created the roles without being able to act as them",
        before: `CREATE ROLE invariant_owner; CREATE ROLE audit_writer;`,
      },
    ])(
      "$name",
      async ({ before }) => {
        await withPgCluster(async (cluster) => {
          const root = createPgDriver({ connectionString: cluster.adminUrl, max: 1 });
          await root.query(
            `CREATE ROLE ${ADMIN} LOGIN NOSUPERUSER CREATEROLE CREATEDB BYPASSRLS PASSWORD '${PASSWORD}'`,
          );
          await root.query(`CREATE DATABASE managed OWNER ${ADMIN}`);
          const admin = createPgDriver({
            connectionString: buildConnectionUrl(cluster.adminUrl, {
              database: "managed",
              user: ADMIN,
              password: PASSWORD,
            }),
            max: 1,
          });
          try {
            if (cluster.serverVersionNum < 160_000) {
              // Before 16 only a superuser can create a BYPASSRLS role, unless the host allows it.
              await expect(admin.query(BOOTSTRAP)).rejects.toMatchObject({ code: "42501" });
              await root.query("CREATE ROLE migrator LOGIN BYPASSRLS");
            }
            if (before !== "") {
              await admin.query(before);
              await expect(admin.query("SET ROLE invariant_owner")).rejects.toMatchObject({
                code: "42501",
              });
            }
            await admin.query(BOOTSTRAP);
            const actsAs = `
              SELECT r.rolname,
                     (SELECT count(*)::text FROM pg_auth_members m WHERE m.roleid = r.oid) AS grants
                FROM pg_roles r
               WHERE r.rolname = ANY('{${[...OWNERS, "app_web", "app_worker"].join(",")}}'::name[])
                 AND pg_has_role('${ADMIN}', r.oid, 'USAGE')
               ORDER BY r.rolname`;
            const first = await admin.query<{ readonly rolname: string }>(actsAs);
            expect(first.rows.map((r) => r.rolname)).toEqual(OWNERS);

            await admin.query(BOOTSTRAP);
            expect((await admin.query(actsAs)).rows).toEqual(first.rows);

            const contract = { tableSchema: "app", expectSearchOwnerBypassRls: false };
            const report = await verifyRuntimeContract(admin, {
              ...contract,
              allowedRoleMembers: [ADMIN],
            });
            expect(report.diagnostics.filter((d) => d.severity === "error")).toEqual([]);
            const strict = await verifyRuntimeContract(admin, contract);
            expect(strict.diagnostics.map((d) => d.code)).toContain(
              "KERNEL_SECRET_OWNER_MEMBERSHIP",
            );
          } finally {
            await admin.close();
            await root.query("DROP DATABASE managed WITH (FORCE)");
            // Dependency order: the admin granted the memberships and owns nothing else now.
            for (const role of [...OWNERS, "app_web", "app_worker", ADMIN]) {
              await root.query(`DROP ROLE IF EXISTS ${role}`);
            }
            await root.close();
          }
        });
      },
      60_000,
    );
  },
);
