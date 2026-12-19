/**
 * Core invariant: W0 validates input before `BEGIN`, enters `asUser` as `app_web`,
 * and delegates atomic tenant + founder creation exclusively to `SECURITY DEFINER`
 * `app.create_tenant()` (owned by `invariant_owner`), leaving `owner_count = 1`.
 */

import type { PgDriver, TransitionResult } from "@pgcanon/kernel";
import type { CreatedTenantValue, WithMetrics } from "../port.js";
import { runWriteTx } from "./envelope.js";

interface CreateTenantRawRow {
  readonly tenant_id: string;
  readonly name: string;
  readonly owner_count: string;
  readonly created_at: string;
}

export async function runW0CreateTenant(
  webDriver: PgDriver,
  input: { readonly userId: string; readonly name: string; readonly tenantId?: string },
): Promise<TransitionResult<CreatedTenantValue, never, "DuplicateTenantId"> & WithMetrics> {
  if (input.name.trim() === "") {
    return {
      status: "rejected",
      reason: {
        kind: "InvalidInput",
        issues: [{ path: ["name"], message: "Tenant name must be non-empty" }],
      },
      metrics: { envelopeRoundTrips: 0, bodyRoundTrips: 0 },
    };
  }

  return await runWriteTx(
    webDriver,
    {
      operation: "w0.create_tenant",
      accessMode: "READ WRITE",
      constraintMap: {
        tenants_pkey: "DuplicateTenantId",
      },
    },
    async (ctx) => {
      await ctx.envelopeQuery(
        "/* pgcanon:op=w0.enter_user */ SELECT * FROM app.enter_user($1::uuid)",
        [input.userId],
      );

      const res = await ctx.bodyQuery<CreateTenantRawRow>(
        `/* pgcanon:op=w0.create_tenant */
         SELECT
           tenant_id::text AS tenant_id,
           name,
           owner_count::text AS owner_count,
           created_at
         FROM app.create_tenant($1::text, $2::uuid)`,
        [input.name.trim(), input.tenantId ?? null],
      );

      const row = res.rows[0];
      if (row === undefined) {
        return { status: "rejected", reason: { kind: "NotFound" } };
      }

      return {
        status: "applied",
        value: {
          tenantId: row.tenant_id,
          name: row.name,
          ownerCount: Number.parseInt(row.owner_count, 10),
          createdAt: row.created_at,
        },
      };
    },
  );
}
