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

// Kernel roles are cluster-wide, so this needs a pristine cluster of its own.
describe.skipIf(process.env["PGCANON_TEST_ADMIN_URL"] !== undefined)(
  "bootstrap by a non-superuser admin that creates the roles",
  () => {
    it.each([
      { name: "on a fresh cluster", before: "" },
      {
        name: "when it already created the roles without being able to act as them",
        before: `CREATE ROLE migrator LOGIN BYPASSRLS; CREATE ROLE invariant_owner; CREATE ROLE audit_writer;`,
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
            if (before !== "") {
              await admin.query(before);
              await expect(admin.query("SET ROLE migrator")).rejects.toMatchObject({
                code: "42501",
              });
            }
            await admin.query(BOOTSTRAP);
            const memberships = `
              SELECT r.rolname, m.inherit_option, m.set_option, m.grantor::regrole::text AS grantor
                FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.roleid
               WHERE m.member = '${ADMIN}'::regrole AND (m.set_option OR m.inherit_option)
               ORDER BY r.rolname`;
            const first = await admin.query<{ readonly rolname: string }>(memberships);
            expect(first.rows.map((r) => r.rolname)).toEqual(OWNERS);

            await admin.query(BOOTSTRAP);
            expect((await admin.query(memberships)).rows).toEqual(first.rows);

            const contract = { tableSchema: "app", expectSearchOwnerBypassRls: false };
            const report = await verifyRuntimeContract(admin, {
              ...contract,
              allowedRoleMembers: [ADMIN],
            });
            expect(report.diagnostics).toEqual([]);
            const strict = await verifyRuntimeContract(admin, contract);
            expect(strict.diagnostics.map((d) => d.code)).toContain(
              "KERNEL_SECRET_OWNER_MEMBERSHIP",
            );
          } finally {
            await admin.close();
            await root.close();
          }
        });
      },
      60_000,
    );
  },
);
