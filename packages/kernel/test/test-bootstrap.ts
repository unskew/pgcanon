/**
 * Core invariant: The role bootstrap the live audit regressions share: the standard
 * roles created, with fixed test passwords, and no system tables.
 */

import { emitBootstrapSql } from "@pgcanon/verify";

export function rolesBootstrapSql(): string {
  return emitBootstrapSql({
    createRoles: true,
    pinRoleSettings: false,
    includeSystemTables: false,
    passwords: {
      appWeb: "pgcanon_app_web",
      appWorker: "pgcanon_app_worker",
      migrator: "pgcanon_migrator",
    },
  });
}
