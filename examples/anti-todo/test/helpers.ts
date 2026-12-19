/**
 * Core invariant: Each test or suite clones an isolated PostgreSQL 18 database
 * via `STRATEGY FILE_COPY` and opens strictly separated pools (`app_web`,
 * `app_worker`, `migrator`, `admin`) that close and drop cleanly on teardown.
 */

import type { PgDriver } from "@pgcanon/kernel";
import { createPgDriver } from "@pgcanon/kernel";
import type { ClonedDatabaseHandle } from "@pgcanon/kernel/testing";
import { cloneTemplateDatabase } from "@pgcanon/kernel/testing";
import { inject } from "vitest";
import type { AntiTodoPort0a } from "../src/index.js";
import { createRawPgOracle0a } from "../src/index.js";

let cloneCounter = 0;

export interface TestDbContext {
  readonly dbName: string;
  readonly fileCopyMethod: "clone" | "copy";
  readonly serverVersionNum: number;
  readonly web: PgDriver;
  readonly worker: PgDriver;
  readonly migrator: PgDriver;
  readonly admin: PgDriver;
  readonly oracle: AntiTodoPort0a;
  readonly clone: ClonedDatabaseHandle;
  cleanup(): Promise<void>;
}

export async function openTestDatabase(label: string): Promise<TestDbContext> {
  const cfg = inject("pgTestConfig");
  cloneCounter += 1;
  const sanitized = label
    .toLowerCase()
    .replaceAll(/[^a-z0-9]+/g, "_")
    .replaceAll(/^_+|_+$/g, "")
    .slice(0, 24);
  const dbName = `pgc_${sanitized}_${process.pid}_${cloneCounter}`;

  const clone = await cloneTemplateDatabase(
    {
      adminUrl: cfg.adminUrl,
      templateName: cfg.templateName,
      connectRoles: ["migrator", "app_web", "app_worker"],
    },
    dbName,
  );

  const web = createPgDriver({
    connectionString: clone.urlFor("app_web", "pgcanon_app_web"),
    max: 10,
    applicationName: "pgcanon_test_web",
  });
  const worker = createPgDriver({
    connectionString: clone.urlFor("app_worker", "pgcanon_app_worker"),
    max: 10,
    applicationName: "pgcanon_test_worker",
  });
  const migrator = createPgDriver({
    connectionString: clone.urlFor("migrator", "pgcanon_migrator"),
    max: 4,
    applicationName: "pgcanon_test_migrator",
  });
  const admin = createPgDriver({
    connectionString: clone.urlFor("postgres"),
    max: 4,
    applicationName: "pgcanon_test_admin",
  });

  const oracle = createRawPgOracle0a({ web, worker });

  return {
    dbName: clone.dbName,
    fileCopyMethod: clone.fileCopyMethod,
    serverVersionNum: cfg.serverVersionNum,
    web,
    worker,
    migrator,
    admin,
    oracle,
    clone,
    async cleanup(): Promise<void> {
      await Promise.allSettled([web.close(), worker.close(), migrator.close(), admin.close()]);
      await clone.drop();
    },
  };
}
