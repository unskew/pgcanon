/**
 * Core invariant: Vitest globalSetup for the published-package compatibility
 * suite. Boots (or connects to) one PostgreSQL server of any supported major and
 * prepares a template holding only `emitBootstrapSql()` output, so suites share
 * the kernel roles without loading the private kernel's PG 18-only SQL.
 */

import { ensurePgCluster, prepareTemplateDatabase } from "@pgcanon/pgtest";
import { emitBootstrapSql } from "@pgcanon/verify";
import type { TestProject } from "vitest/node";

export default async function globalSetup(project: TestProject): Promise<() => Promise<void>> {
  const cluster = await ensurePgCluster();
  try {
    const template = await prepareTemplateDatabase({
      adminUrl: cluster.adminUrl,
      templateName: `pgcanon_compat_${process.pid}`,
      migratorPassword: "pgcanon_migrator",
      connectRoles: ["migrator", "app_web", "app_worker"],
      migrations: [
        {
          name: "0001_bootstrap.sql",
          sql: emitBootstrapSql({
            passwords: {
              migrator: "pgcanon_migrator",
              appWeb: "pgcanon_app_web",
              appWorker: "pgcanon_app_worker",
            },
          }),
          runAs: "admin",
        },
      ],
    });
    project.provide("pgTestConfig", {
      adminUrl: cluster.adminUrl,
      templateName: template.templateName,
      serverVersion: cluster.serverVersion,
      serverVersionNum: cluster.serverVersionNum,
    });
    return async () => {
      await template.drop().catch(() => {});
      await cluster.stop().catch(() => {});
    };
  } catch (error) {
    await cluster.stop().catch(() => {});
    throw error;
  }
}
