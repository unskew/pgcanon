/**
 * Core invariant: R5 executes strictly as `app_worker`: cross-tenant system/queue
 * operations run under `app.enter_worker()`, audited single-tenant reads run in
 * `READ COMMITTED READ WRITE` via `app.enter_tenant_system()` (logging `xid8`,
 * proven by `app.system_entry_proven()`), outbox leases commit `FOR NO KEY UPDATE
 * SKIP LOCKED` before delivery I/O, and retention delegates to `retention_owner`.
 */

import type { PgDriver, PgInstant, ReadResult, TransitionResult } from "@pgcanon/kernel";
import { getBackendPid } from "@pgcanon/kernel/testing";
import type {
  ClaimedOutboxMessage,
  OracleCallOptions,
  SystemAccessLogEntry,
  TenantSystemOverview,
  WebhookEventView,
  WithMetrics,
} from "../port.js";
import { runReadTx, runWriteTx } from "./envelope.js";

interface WebhookRawRow {
  readonly id: string;
  readonly provider: string;
  readonly event_id: string;
  readonly payload_json: string;
  readonly received_at: string;
}

interface TenantOverviewRawRow {
  readonly tenant_id: string;
  readonly tenant_name: string;
  readonly owner_count: string;
  readonly member_count: string;
  readonly recent_audit_json: string;
}

interface ClaimedOutboxRawRow {
  readonly tenant_id: string;
  readonly id: string;
  readonly topic: string;
  readonly payload_json: string;
  readonly status: "pending" | "processing" | "delivered" | "failed";
  readonly attempts: string;
  readonly available_at: string;
  readonly created_at: string;
}

export async function runR5ListRecentWebhooks(
  workerDriver: PgDriver,
  input: { readonly actor: string; readonly provider?: string; readonly limit: number },
): Promise<ReadResult<readonly WebhookEventView[]> & WithMetrics> {
  return await runReadTx(
    workerDriver,
    { operation: "r5.list_recent_webhooks", accessMode: "READ ONLY" },
    async (ctx) => {
      await ctx.envelopeQuery(
        "/* pgcanon:op=r5.enter_worker */ SELECT * FROM app.enter_worker($1::text)",
        [input.actor],
      );

      const providerFilter = input.provider ?? null;
      const res = await ctx.bodyQuery<WebhookRawRow>(
        `/* pgcanon:op=r5.list_recent_webhooks */
         SELECT
           w.id::text AS id,
           w.provider,
           w.event_id,
           w.payload_json::text AS payload_json,
           app.canonical_instant(w.received_at) AS received_at
         FROM public.webhook_events w
         WHERE ($1::text IS NULL OR w.provider = $1::text)
         ORDER BY w.received_at DESC, w.id DESC
         LIMIT $2::int`,
        [providerFilter, input.limit],
      );

      return {
        status: "ok",
        value: res.rows.map((row) => ({
          id: row.id,
          provider: row.provider,
          eventId: row.event_id,
          payload: JSON.parse(row.payload_json) as unknown,
          receivedAt: row.received_at,
        })),
      };
    },
  );
}

export async function runR5IngestWebhookEvent(
  workerDriver: PgDriver,
  input: {
    readonly actor: string;
    readonly provider: string;
    readonly eventId: string;
    readonly payload: Record<string, unknown>;
  },
): Promise<TransitionResult<WebhookEventView, never, "DuplicateWebhookEvent"> & WithMetrics> {
  if (input.provider.trim() === "" || input.eventId.trim() === "") {
    return {
      status: "rejected",
      reason: {
        kind: "InvalidInput",
        issues: [{ path: ["provider"], message: "provider and eventId must be non-empty" }],
      },
      metrics: { envelopeRoundTrips: 0, bodyRoundTrips: 0 },
    };
  }

  return await runWriteTx(
    workerDriver,
    {
      operation: "r5.ingest_webhook_event",
      accessMode: "READ WRITE",
      constraintMap: {
        webhook_events_provider_event_unique: "DuplicateWebhookEvent",
      },
    },
    async (ctx) => {
      await ctx.envelopeQuery(
        "/* pgcanon:op=r5.enter_worker */ SELECT * FROM app.enter_worker($1::text)",
        [input.actor],
      );

      const res = await ctx.bodyQuery<WebhookRawRow>(
        `/* pgcanon:op=r5.ingest_webhook_event */
         INSERT INTO public.webhook_events (provider, event_id, payload_json)
         VALUES ($1::text, $2::text, $3::jsonb)
         RETURNING
           id::text AS id,
           provider,
           event_id,
           payload_json::text AS payload_json,
           app.canonical_instant(received_at) AS received_at`,
        [input.provider, input.eventId, JSON.stringify(input.payload)],
      );

      const row = res.rows[0];
      if (row === undefined) {
        return { status: "rejected", reason: { kind: "NotFound" } };
      }

      return {
        status: "applied",
        value: {
          id: row.id,
          provider: row.provider,
          eventId: row.event_id,
          payload: JSON.parse(row.payload_json) as unknown,
          receivedAt: row.received_at,
        },
      };
    },
  );
}

export async function runR5ReadTenantSystemOverview(
  workerDriver: PgDriver,
  input: { readonly tenantId: string; readonly actor: string; readonly reason: string },
): Promise<ReadResult<TenantSystemOverview> & WithMetrics> {
  // Audited system reads MUST run READ WRITE on primary so enter_tenant_system writes system_access_log.
  return await runReadTx(
    workerDriver,
    { operation: "r5.read_tenant_system_overview", accessMode: "READ WRITE" },
    async (ctx) => {
      const entry = await ctx.envelopeQuery<{
        readonly now_utc: string;
        readonly audit_id: string;
      }>(
        `/* pgcanon:op=r5.enter_tenant_system */
         SELECT now_utc, audit_id::text AS audit_id
           FROM app.enter_tenant_system($1::uuid, $2::text, $3::text)`,
        [input.tenantId, input.actor, input.reason],
      );
      const auditId = entry.rows[0]?.audit_id;
      if (auditId === undefined) {
        return { status: "failed", reason: { kind: "NotFound" } };
      }

      const res = await ctx.bodyQuery<TenantOverviewRawRow>(
        `/* pgcanon:op=r5.read_tenant_system_overview */
         SELECT
           t.id::text AS tenant_id,
           t.name AS tenant_name,
           t.owner_count::text AS owner_count,
           members.member_count::text AS member_count,
           audits.recent_audit_json::text AS recent_audit_json
         FROM public.tenants t
         LEFT JOIN LATERAL (
           SELECT pg_catalog.count(*) AS member_count
           FROM public.tenant_members tm
           WHERE tm.tenant_id = t.id
         ) members ON true
         LEFT JOIN LATERAL (
           SELECT coalesce(
             pg_catalog.json_agg(
               pg_catalog.json_build_object(
                 'id', l.id::text,
                 'actor', l.actor,
                 'reason', l.reason,
                 'enteredAt', app.canonical_instant(l.entered_at)
               )
               ORDER BY l.entered_at DESC, l.id DESC
             ),
             '[]'::json
           ) AS recent_audit_json
           FROM (
             SELECT id, actor, reason, entered_at
               FROM public.system_access_log
              WHERE tenant_id = t.id
              ORDER BY entered_at DESC, id DESC
              LIMIT 10
           ) l
         ) audits ON true
         WHERE t.id = $1::uuid
         LIMIT 1`,
        [input.tenantId],
      );

      const row = res.rows[0];
      if (row === undefined) {
        return { status: "failed", reason: { kind: "NotFound" } };
      }

      const recentAuditEntries = JSON.parse(
        row.recent_audit_json,
      ) as readonly SystemAccessLogEntry[];
      return {
        status: "ok",
        value: {
          auditId,
          tenantId: row.tenant_id,
          tenantName: row.tenant_name,
          ownerCount: Number.parseInt(row.owner_count, 10),
          memberCount: Number.parseInt(row.member_count, 10),
          recentAuditEntries,
        },
      };
    },
  );
}

export async function runR5ClaimOutboxBatch(
  workerDriver: PgDriver,
  input: { readonly actor: string; readonly limit: number; readonly leaseSeconds: number },
  opts?: OracleCallOptions,
): Promise<ReadResult<readonly ClaimedOutboxMessage[]> & WithMetrics> {
  return await runReadTx(
    workerDriver,
    { operation: "r5.claim_outbox_batch", accessMode: "READ WRITE" },
    async (ctx) => {
      await ctx.envelopeQuery(
        "/* pgcanon:op=r5.enter_worker */ SELECT * FROM app.enter_worker($1::text)",
        [input.actor],
      );
      const hookCtx = { getBackendPid: () => getBackendPid(ctx.conn) };
      await opts?.testHooks?.afterEntry?.(hookCtx);

      const res = await ctx.bodyQuery<ClaimedOutboxRawRow>(
        `/* pgcanon:op=r5.claim_outbox_batch */
         WITH claimed AS (
           SELECT o.tenant_id, o.id
             FROM public.outbox_messages o
            WHERE o.status IN ('pending', 'processing')
              AND o.delivered_at IS NULL
              AND o.available_at <= pg_catalog.now()
            ORDER BY o.available_at ASC, o.id ASC
            LIMIT $1::int
              FOR NO KEY UPDATE SKIP LOCKED
         )
         UPDATE public.outbox_messages target
            SET status = 'processing',
                attempts = target.attempts + 1,
                available_at = pg_catalog.now() + ($2::int * interval '1 second')
           FROM claimed
          WHERE target.tenant_id = claimed.tenant_id
            AND target.id = claimed.id
         RETURNING
           target.tenant_id::text AS tenant_id,
           target.id::text AS id,
           target.topic,
           target.payload_json::text AS payload_json,
           target.status,
           target.attempts::text AS attempts,
           app.canonical_instant(target.available_at) AS available_at,
           app.canonical_instant(target.created_at) AS created_at`,
        [input.limit, input.leaseSeconds],
      );

      await opts?.testHooks?.beforeCommit?.(hookCtx);

      return {
        status: "ok",
        value: res.rows.map((row) => ({
          tenantId: row.tenant_id,
          id: row.id,
          topic: row.topic,
          payload: JSON.parse(row.payload_json) as unknown,
          status: row.status,
          attempts: Number.parseInt(row.attempts, 10),
          availableAt: row.available_at,
          createdAt: row.created_at,
        })),
      };
    },
  );
}

export async function runR5MarkOutboxDelivered(
  workerDriver: PgDriver,
  input: { readonly actor: string; readonly tenantId: string; readonly messageId: string },
): Promise<TransitionResult<{ readonly deliveredAt: PgInstant }, never> & WithMetrics> {
  return await runWriteTx(
    workerDriver,
    { operation: "r5.mark_outbox_delivered", accessMode: "READ WRITE" },
    async (ctx) => {
      await ctx.envelopeQuery(
        "/* pgcanon:op=r5.enter_worker */ SELECT * FROM app.enter_worker($1::text)",
        [input.actor],
      );

      const res = await ctx.bodyQuery<{ readonly delivered_at: string }>(
        `/* pgcanon:op=r5.mark_outbox_delivered */
         UPDATE public.outbox_messages
            SET status = 'delivered',
                delivered_at = pg_catalog.now()
          WHERE tenant_id = $1::uuid
            AND id = $2::uuid
            AND delivered_at IS NULL
         RETURNING app.canonical_instant(delivered_at) AS delivered_at`,
        [input.tenantId, input.messageId],
      );

      const row = res.rows[0];
      if (row === undefined) {
        return { status: "rejected", reason: { kind: "NotFound" } };
      }

      return {
        status: "applied",
        value: { deliveredAt: row.delivered_at },
      };
    },
  );
}

export async function runR5PruneExpiredWebhooks(
  workerDriver: PgDriver,
  input: { readonly batchLimit?: number },
): Promise<ReadResult<{ readonly deletedCount: number }> & WithMetrics> {
  return await runReadTx(
    workerDriver,
    { operation: "r5.prune_expired_webhooks", accessMode: "READ WRITE" },
    async (ctx) => {
      const res = await ctx.bodyQuery<{ readonly deleted_count: string }>(
        `/* pgcanon:op=r5.prune_expired_webhooks */
         SELECT app.prune_webhook_events($1::int)::text AS deleted_count`,
        [input.batchLimit ?? 1000],
      );
      const count = Number.parseInt(res.rows[0]?.deleted_count ?? "0", 10);
      return {
        status: "ok",
        value: { deletedCount: count },
      };
    },
  );
}
