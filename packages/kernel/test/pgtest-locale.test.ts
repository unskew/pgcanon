/**
 * Core invariant: `ensurePgCluster()` boots without a locale in the environment,
 * as in GUI-launched editors, where macOS otherwise aborts the postmaster.
 */

import { withPgCluster } from "@pgcanon/pgtest";
import { afterEach, describe, expect, it, vi } from "vitest";

describe.skipIf(process.env["PGCANON_TEST_ADMIN_URL"] !== undefined)("pgtest locale", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it("boots a cluster when LANG and LC_* are unset", async () => {
    for (const name of ["LANG", "LC_ALL", "LC_CTYPE"]) vi.stubEnv(name, undefined);
    await withPgCluster(async (cluster) => {
      expect(cluster.serverVersionNum).toBeGreaterThanOrEqual(150_000);
    });
  }, 60_000);
});
