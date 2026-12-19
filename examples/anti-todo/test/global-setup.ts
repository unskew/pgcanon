/**
 * Core invariant: Vitest globalSetup boots (or connects to) PostgreSQL 18+,
 * builds one migrated template database per test run (`STRATEGY FILE_COPY` source),
 * exposes coordinates to test workers, and tears down cleanly on exit.
 */

import { readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { ensurePg18Cluster, prepareTemplateDatabase } from "@pgcanon/kernel/testing";
import type { TestProject } from "vitest/node";

export interface PgTestInjectedConfig {
  readonly adminUrl: string;
  readonly templateName: string;
  readonly serverVersion: string;
  readonly serverVersionNum: number;
}

declare module "vitest" {
  export interface ProvidedContext {
    pgTestConfig: PgTestInjectedConfig;
  }
}

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const SQL_DIR = resolve(THIS_DIR, "../sql");

export default async function globalSetup(project: TestProject): Promise<() => Promise<void>> {
  const cluster = await ensurePg18Cluster();
  try {
    const templateName = `pgcanon_tpl_0a_${process.pid}`;

    const [sql0001, sql0002] = await Promise.all([
      readFile(resolve(SQL_DIR, "0001_roles_and_helpers.sql"), "utf8"),
      readFile(resolve(SQL_DIR, "0002_tenancy_and_system.sql"), "utf8"),
    ]);

    const template = await prepareTemplateDatabase({
      adminUrl: cluster.adminUrl,
      templateName,
      migratorPassword: "pgcanon_migrator",
      connectRoles: ["migrator", "app_web", "app_worker"],
      migrations: [
        { name: "0001_roles_and_helpers.sql", sql: sql0001, runAs: "admin" },
        { name: "0002_tenancy_and_system.sql", sql: sql0002, runAs: "admin" },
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
