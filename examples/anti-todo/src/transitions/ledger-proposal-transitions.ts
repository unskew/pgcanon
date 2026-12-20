/**
 * Core invariant: Declarative `Transition` definitions for Iteration 0b write
 * scenarios (`W3` double-entry ledger via `lockedTransition` + `lockPeers FOR SHARE`
 * + `unnest` + receipts; `W4` credit adjustments via `lockedTransition` + anchor
 * pre-lock + derived `can`/`canApply`; `W5` export batch seal via `sqlTransition` +
 * advisory footprint + `unnest` + zero-`RETURNING` `sink`; `W6` draft edits via
 * `lockedTransition` + OCC `StaleVersion` + scoped `three-step` & PG 18 `MERGE`).
 */

import {
  apply,
  asSystem,
  assertCanonicalPgInstant,
  asTenant,
  can,
  canApply,
  codecs,
  defineProjection,
  type EffectNode,
  expr,
  nullableField,
  outputShape,
  type PgDriver,
  parsePgBigInt,
  type StandardSchemaV1,
  type TransitionRunOptions,
  transition,
} from "@pgcanon/kernel";
import { antiTodoGraph } from "../graph/index.js";
import { decideLedgerTransaction } from "../oracles/w3-post-ledger.js";
import {
  decideCreditAdjustment,
  type LockedSupersededCredit,
} from "../oracles/w4-credit-adjustment.js";
import { decideEditDraftProposal } from "../oracles/w6-edit-proposal.js";
import type {
  CreditGuard,
  EditedProposalValue,
  EditProposalGuard,
  IssuedCreditAdjustmentValue,
  LedgerLegInput,
  LedgerScope,
  PostedLedgerTransactionValue,
  PostLedgerGuard,
  ProposalLinePatchInput,
  ProposalStatus,
  SealBatchGuard,
  SealedExportBatchValue,
} from "../port.js";

const statusCodec = codecs.enum("draft", "sent", "approved");

const supersededCreditParamsSchema: StandardSchemaV1<{
  readonly proposalId: string;
  readonly creditId: string;
}> = {
  "~standard": {
    version: 1,
    vendor: "pgcanon-anti-todo",
    validate(raw) {
      const v = raw as { readonly proposalId?: unknown; readonly creditId?: unknown } | null;
      if (!v || typeof v.proposalId !== "string" || typeof v.creditId !== "string") {
        return { issues: [{ path: [], message: "Expected proposalId and creditId" }] };
      }
      return { value: { proposalId: v.proposalId, creditId: v.creditId } };
    },
  },
};

const supersededCreditProjection = defineProjection(antiTodoGraph, {
  name: "w4.load_superseded_credit",
  from: "credit_adjustments",
  alias: "ca",
  cardinality: "one",
  scopes: ["tenant"],
  inputSchema: supersededCreditParamsSchema,
  where: ({ cols, params, expr: e }) =>
    e.and(
      e.eq(cols.proposal_id, e.param(params.proposalId, codecs.uuid)),
      e.eq(cols.id, e.param(params.creditId, codecs.uuid)),
    ),
  select: ({ cols, expr: e }) => ({
    id: cols.id,
    amountMinor: cols.amount_minor,
    alreadySuperseded: e.exists({
      table: antiTodoGraph.tables.credit_adjustments,
      alias: "newer",
      where: (nc) => e.and(e.eq(nc.proposal_id, cols.proposal_id), e.eq(nc.supersedes_id, cols.id)),
    }),
  }),
});

// ---------------------------------------------------------------------------
// W3 — Post Double-Entry Ledger Transaction (`lockedTransition` + `lockPeers`
//      + `unnest` + Advisory-Locked Applied-Only Receipts)
// ---------------------------------------------------------------------------
export interface PostLedgerInput {
  readonly description: string;
  readonly externalRef?: string | null;
  readonly reversesTxId?: string | null;
  readonly legs: readonly LedgerLegInput[];
  readonly idempotencyKey?: string;
  readonly idempotencyScope?: "principal" | "shared";
}

const postLedgerSchema: StandardSchemaV1<PostLedgerInput> = {
  "~standard": {
    version: 1,
    vendor: "pgcanon-anti-todo",
    validate(raw) {
      const v = raw as Partial<PostLedgerInput> | null;
      if (!v || typeof v.description !== "string" || v.description.trim() === "") {
        return { issues: [{ path: ["description"], message: "Description must be non-empty" }] };
      }
      const legs = v.legs ?? [];
      for (let i = 0; i < legs.length; i += 1) {
        if (legs[i]?.amountMinor === 0n) {
          return {
            issues: [{ path: ["legs", i, "amountMinor"], message: "Leg amount must be non-zero" }],
          };
        }
      }
      const ext =
        v.externalRef === undefined || v.externalRef === null || v.externalRef.trim() === ""
          ? null
          : v.externalRef.trim();
      return {
        value: {
          description: v.description.trim(),
          externalRef: ext,
          reversesTxId: v.reversesTxId ?? null,
          legs,
          ...(v.idempotencyKey !== undefined ? { idempotencyKey: v.idempotencyKey } : {}),
          ...(v.idempotencyScope !== undefined ? { idempotencyScope: v.idempotencyScope } : {}),
        },
      };
    },
  },
};

export const postLedgerTransactionTransition = transition(
  antiTodoGraph,
  "w3.post_ledger_transaction",
)
  .scopes("tenant", "system")
  .requiredRoles("owner", "member")
  .touchesTables("ledger_transactions", "ledger_entries")
  .input(postLedgerSchema)
  .guards<PostLedgerGuard>()
  .output(
    outputShape({
      transactionId: codecs.uuid,
      tenantId: codecs.uuid,
      description: codecs.text,
      externalRef: nullableField(codecs.text),
      entryCount: codecs.integer,
      totalDebitMinor: codecs.bigint,
      createdAt: codecs.timestamptz,
    }),
  )
  .onConstraint({
    ledger_transactions_tenant_external_ref_unique: "DuplicateExternalRef",
    ledger_transactions_tenant_reverses_unique: "AlreadyReversed",
    ledger_entries_account_currency_fk: "CurrencyMismatch",
    ledger_entries_archived_account: "AccountArchived",
    ledger_entries_zero_sum: "Unbalanced",
  })
  .idempotency(({ input }) =>
    input.idempotencyKey === undefined
      ? undefined
      : {
          key: input.idempotencyKey,
          ...(input.idempotencyScope !== undefined ? { scope: input.idempotencyScope } : {}),
          canonicalInput: {
            description: input.description,
            externalRef: input.externalRef ?? null,
            reversesTxId: input.reversesTxId ?? null,
            legs: input.legs.map((l) => ({
              accountId: l.accountId,
              amountMinor: l.amountMinor,
              currency: l.currency,
            })),
          },
        },
  )
  .evaluateCan(async ({ target }) => {
    if (target.legs !== undefined) {
      if (target.legs.length < 2) {
        return {
          allowed: false,
          reason: {
            kind: "GuardFailed",
            guard: "minLegs",
            detail: "At least 2 ledger legs are required",
          },
        };
      }
      const sumsByCurrency = new Map<string, bigint>();
      for (const leg of target.legs) {
        sumsByCurrency.set(
          leg.currency,
          (sumsByCurrency.get(leg.currency) ?? 0n) + leg.amountMinor,
        );
      }
      for (const [currency, sum] of sumsByCurrency.entries()) {
        if (sum !== 0n) {
          return {
            allowed: false,
            reason: {
              kind: "GuardFailed",
              guard: "unbalanced",
              detail: `Currency ${currency} legs sum to ${sum.toString()}, expected 0`,
            },
          };
        }
      }
    }
    return { allowed: true };
  })
  .locked({
    locks: ({ input }) => {
      const distinctIds = [...new Set(input.legs.map((l) => l.accountId))];
      if (distinctIds.length === 0) return [];
      return [
        {
          kind: "lockPeers",
          table: "ledger_accounts",
          keys: distinctIds.map((id) => ({ id })),
          strength: "FOR SHARE",
          selectColumns: ["id", "currency", "archived_at"],
        },
      ];
    },
    loadState: async ({ lockedRows }) => {
      const rows = lockedRows[0] ?? [];
      return rows.map((r) => ({
        id: r["id"] ?? "",
        currency: r["currency"] ?? "",
        archivedAt:
          r["archived_at"] === null || r["archived_at"] === undefined
            ? null
            : assertCanonicalPgInstant(r["archived_at"], "archived_at"),
      }));
    },
    decide: ({ state, input, scope, runtime, newId, effects }) => {
      const decision = decideLedgerTransaction({ accounts: state, legs: input.legs, newId });
      if (!decision.ok) {
        if (decision.guard === "accountNotFound") return { kind: "notFound" };
        return {
          kind: "guardFailed",
          guard: decision.guard,
          ...(decision.detail !== undefined ? { detail: decision.detail } : {}),
        };
      }

      const tenantId = runtime.tenantId ?? "";
      const recordedByUserId = scope.kind === "tenant" ? scope.userId : null;
      const recordedByActor = scope.kind === "system" ? scope.actor : null;

      return {
        kind: "apply",
        effects: [
          effects.insert(
            "ledger_transactions",
            {
              id: decision.transactionId,
              description: input.description,
              external_ref: input.externalRef ?? null,
              entry_count: decision.entries.length,
              reverses_tx_id: input.reversesTxId ?? null,
              recorded_by_user_id: recordedByUserId,
              recorded_by_actor: recordedByActor,
            },
            { returning: ["id", "created_at"] },
          ),
          effects.bulkInsert(
            "ledger_entries",
            ["id", "transaction_id", "account_id", "amount_minor", "currency"],
            decision.entries.map((e) => ({
              id: e.id,
              transaction_id: decision.transactionId,
              account_id: e.accountId,
              amount_minor: e.amountMinor,
              currency: e.currency,
            })),
          ),
        ],
        buildValue: ({ effectRows }) => {
          const headerRow = effectRows[0]?.[0];
          return {
            transactionId: headerRow?.["id"] ?? decision.transactionId,
            tenantId,
            description: input.description,
            externalRef: input.externalRef ?? null,
            entryCount: decision.entries.length,
            totalDebitMinor: decision.totalDebitMinor,
            createdAt: assertCanonicalPgInstant(headerRow?.["created_at"] ?? "", "createdAt"),
          } satisfies PostedLedgerTransactionValue;
        },
      };
    },
  });

// ---------------------------------------------------------------------------
// W4 — Issue Capped Credit Adjustment (`lockedTransition` + Proposal Anchor
//      Pre-Lock + Receipts + Derived `can` / `canApply`)
// ---------------------------------------------------------------------------
export interface IssueCreditInput {
  readonly proposalId: string;
  readonly amountMinor: bigint;
  readonly reason: string;
  readonly supersedesId?: string | null;
  readonly idempotencyKey?: string;
  readonly idempotencyScope?: "principal" | "shared";
}

const issueCreditSchema: StandardSchemaV1<IssueCreditInput> = {
  "~standard": {
    version: 1,
    vendor: "pgcanon-anti-todo",
    validate(raw) {
      const v = raw as Partial<IssueCreditInput> | null;
      if (
        !v ||
        typeof v.proposalId !== "string" ||
        typeof v.amountMinor !== "bigint" ||
        v.amountMinor <= 0n ||
        typeof v.reason !== "string" ||
        v.reason.trim() === ""
      ) {
        return {
          issues: [
            { path: ["amountMinor"], message: "amountMinor must be > 0 and reason non-empty" },
          ],
        };
      }
      return {
        value: {
          proposalId: v.proposalId,
          amountMinor: v.amountMinor,
          reason: v.reason.trim(),
          supersedesId: v.supersedesId ?? null,
          ...(v.idempotencyKey !== undefined ? { idempotencyKey: v.idempotencyKey } : {}),
          ...(v.idempotencyScope !== undefined ? { idempotencyScope: v.idempotencyScope } : {}),
        },
      };
    },
  },
};

export const issueCreditAdjustmentTransition = transition(
  antiTodoGraph,
  "w4.issue_credit_adjustment",
)
  .scopes("tenant")
  .requiredRoles("owner", "member")
  .touchesTables("credit_adjustments")
  .input(issueCreditSchema)
  .guards<CreditGuard>()
  .output(
    outputShape({
      adjustmentId: codecs.uuid,
      tenantId: codecs.uuid,
      proposalId: codecs.uuid,
      amountMinor: codecs.bigint,
      creditedMinorAfter: codecs.bigint,
      supersedesId: nullableField(codecs.uuid),
      createdAt: codecs.timestamptz,
    }),
  )
  .onConstraint({
    proposals_credited_le_total: "CreditExceedsTotal",
    credit_adjustments_tenant_supersedes_unique: "AlreadySuperseded",
    credit_adjustments_proposal_status: "ProposalNotCreditable",
  })
  .idempotency(({ input }) =>
    input.idempotencyKey === undefined
      ? undefined
      : {
          key: input.idempotencyKey,
          ...(input.idempotencyScope !== undefined ? { scope: input.idempotencyScope } : {}),
          canonicalInput: {
            proposalId: input.proposalId,
            amountMinor: input.amountMinor,
            reason: input.reason,
            supersedesId: input.supersedesId ?? null,
          },
        },
  )
  .evaluateCan(async ({ read, runtime, actorRole, target }) => {
    if (actorRole !== "owner" && actorRole !== "member") {
      return {
        allowed: false,
        reason: { kind: "Forbidden" },
        detail: { remainingCreditMinor: 0n },
      };
    }
    if (target.proposalId === undefined) {
      return {
        allowed: false,
        reason: { kind: "NotFound" },
        detail: { remainingCreditMinor: 0n },
      };
    }
    const rows = await read.query<{
      readonly status: ProposalStatus;
      readonly total_minor: string;
      readonly credited_minor: string;
    }>(
      `SELECT status, total_minor::text AS total_minor, credited_minor::text AS credited_minor
         FROM public.proposals
        WHERE tenant_id = $1::uuid AND id = $2::uuid
        LIMIT 1`,
      [runtime.tenantId, target.proposalId],
    );
    const row = rows[0];
    if (row === undefined) {
      return {
        allowed: false,
        reason: { kind: "NotFound" },
        detail: { remainingCreditMinor: 0n },
      };
    }
    const total = parsePgBigInt(row.total_minor, "total_minor");
    const credited = parsePgBigInt(row.credited_minor, "credited_minor");
    const remaining = total > credited ? total - credited : 0n;
    if (row.status !== "draft" && row.status !== "sent") {
      return {
        allowed: false,
        reason: { kind: "GuardFailed", guard: "proposalNotCreditable" },
        detail: { remainingCreditMinor: 0n },
      };
    }
    if (target.supersedesId !== undefined && target.supersedesId !== null) {
      const superseded = await read.readProjection(supersededCreditProjection, {
        proposalId: target.proposalId,
        creditId: target.supersedesId,
      });
      if (superseded === null) {
        return {
          allowed: false,
          reason: { kind: "GuardFailed", guard: "supersedesNotFound" },
          detail: { remainingCreditMinor: remaining },
        };
      }
      if (superseded.alreadySuperseded) {
        return {
          allowed: false,
          reason: { kind: "GuardFailed", guard: "alreadySuperseded" },
          detail: { remainingCreditMinor: remaining },
        };
      }
      const priorCredited = credited - superseded.amountMinor;
      const effectiveRemaining = total > priorCredited ? total - priorCredited : 0n;
      if (
        target.amountMinor !== undefined &&
        credited + (target.amountMinor - superseded.amountMinor) > total
      ) {
        return {
          allowed: false,
          reason: { kind: "GuardFailed", guard: "exceedsProposalTotal" },
          detail: { remainingCreditMinor: effectiveRemaining },
        };
      }
      return { allowed: true, detail: { remainingCreditMinor: effectiveRemaining } };
    }
    if (target.amountMinor !== undefined && credited + target.amountMinor > total) {
      return {
        allowed: false,
        reason: { kind: "GuardFailed", guard: "exceedsProposalTotal" },
        detail: { remainingCreditMinor: remaining },
      };
    }
    if (remaining <= 0n) {
      return {
        allowed: false,
        reason: { kind: "GuardFailed", guard: "exceedsProposalTotal", detail: "noRemainingCredit" },
        detail: { remainingCreditMinor: 0n },
      };
    }
    return { allowed: true, detail: { remainingCreditMinor: remaining } };
  })
  .locked({
    // `credit_adjustments` is covered by the `export_batch_seal` footprint: credit writers
    // hold its advisory anchor SHARED (never blocking each other) so they serialize only
    // against the exclusive W5 sealer. Advisory locks run first, so the proposal anchor
    // row is `lockedRows[1]`.
    locks: ({ input, runtime }) => [
      {
        kind: "advisoryLock",
        key: `pgcanon:export_seal:${runtime.tenantId ?? ""}`,
        shared: true,
      },
      {
        kind: "scopeLock",
        table: "proposals",
        where: { id: input.proposalId },
        strength: "FOR NO KEY UPDATE",
        assertExactlyOne: false,
        selectColumns: ["id", "status", "total_minor", "credited_minor"],
      },
    ],
    loadState: async ({ lockedRows, read, input }) => {
      const propRow = lockedRows[1]?.[0];
      if (propRow === undefined) return null;
      let superseded: LockedSupersededCredit | null = null;
      if (input.supersedesId !== undefined && input.supersedesId !== null) {
        const supRow = await read.readProjection(supersededCreditProjection, {
          proposalId: input.proposalId,
          creditId: input.supersedesId,
        });
        if (supRow !== null) {
          superseded = supRow;
        }
      }
      return {
        proposal: {
          id: propRow["id"] ?? "",
          status: statusCodec.decode(propRow["status"] ?? ""),
          totalMinor: parsePgBigInt(propRow["total_minor"] ?? "0", "totalMinor"),
          creditedMinor: parsePgBigInt(propRow["credited_minor"] ?? "0", "creditedMinor"),
        },
        superseded,
      };
    },
    decide: ({ state, input, runtime, effects }) => {
      const supersedesId = input.supersedesId ?? null;
      const decision = decideCreditAdjustment({
        proposal: state.proposal,
        amountMinor: input.amountMinor,
        supersedesId,
        superseded: state.superseded,
      });
      if (!decision.ok) {
        return {
          kind: "guardFailed",
          guard: decision.guard,
          ...(decision.detail !== undefined ? { detail: decision.detail } : {}),
        };
      }

      const tenantId = runtime.tenantId ?? "";
      const userId = runtime.userId ?? "";
      return {
        kind: "apply",
        effects: [
          effects.insert(
            "credit_adjustments",
            {
              proposal_id: input.proposalId,
              amount_minor: input.amountMinor,
              reason: input.reason,
              supersedes_id: supersedesId,
              created_by: userId,
            },
            { returning: ["id", "created_at"] },
          ),
        ],
        buildValue: ({ effectRows }) => {
          const ins = effectRows[0]?.[0];
          return {
            adjustmentId: ins?.["id"] ?? "",
            tenantId,
            proposalId: input.proposalId,
            amountMinor: input.amountMinor,
            creditedMinorAfter: decision.creditedMinorAfter,
            supersedesId,
            createdAt: assertCanonicalPgInstant(ins?.["created_at"] ?? "", "createdAt"),
          } satisfies IssuedCreditAdjustmentValue;
        },
      };
    },
  });

// ---------------------------------------------------------------------------
// W5 — Seal Export Batch & Emit Outbox (`sqlTransition` + Advisory Footprint
//      + Bulk `unnest` + Zero-`RETURNING` `sink` + Receipts)
// ---------------------------------------------------------------------------
export interface SealExportBatchInput {
  readonly batchCode: string;
  readonly idempotencyKey?: string;
  readonly idempotencyScope?: "principal" | "shared";
}

const sealBatchSchema: StandardSchemaV1<SealExportBatchInput> = {
  "~standard": {
    version: 1,
    vendor: "pgcanon-anti-todo",
    validate(raw) {
      const v = raw as Partial<SealExportBatchInput> | null;
      if (!v || typeof v.batchCode !== "string" || v.batchCode.trim() === "") {
        return { issues: [{ path: ["batchCode"], message: "batchCode must be non-empty" }] };
      }
      return {
        value: {
          batchCode: v.batchCode.trim(),
          ...(v.idempotencyKey !== undefined ? { idempotencyKey: v.idempotencyKey } : {}),
          ...(v.idempotencyScope !== undefined ? { idempotencyScope: v.idempotencyScope } : {}),
        },
      };
    },
  },
};

export const sealExportBatchTransition = transition(antiTodoGraph, "w5.seal_export_batch")
  .scopes("tenant")
  .requiredRoles("owner", "member")
  .touchesTables("export_batches", "export_batch_items", "outbox_messages")
  .input(sealBatchSchema)
  .guards<SealBatchGuard>()
  .output(
    outputShape({
      batchId: codecs.uuid,
      tenantId: codecs.uuid,
      batchCode: codecs.text,
      itemCount: codecs.integer,
      totalAmountMinor: codecs.bigint,
      sealedAt: codecs.timestamptz,
    }),
  )
  .onConstraint({
    export_batches_tenant_code_unique: "DuplicateBatchCode",
    export_batch_items_tenant_adjustment_unique: "AlreadyExported",
  })
  .idempotency(({ input }) =>
    input.idempotencyKey === undefined
      ? undefined
      : {
          key: input.idempotencyKey,
          ...(input.idempotencyScope !== undefined ? { scope: input.idempotencyScope } : {}),
          canonicalInput: { batchCode: input.batchCode },
        },
  )
  .sql({
    locks: ({ runtime }) => [
      {
        kind: "advisoryLock",
        key: `pgcanon:export_seal:${runtime.tenantId ?? ""}`,
      },
    ],
    execute: async ({ runtime, input, effects, queryCte, runEffect }) => {
      const tenantId = runtime.tenantId ?? "";
      const userId = runtime.userId ?? "";

      const unbatched = await queryCte(
        "w5.select_unbatched",
        [
          {
            name: "unbatched_credits",
            readsTables: ["credit_adjustments", "export_batch_items"],
            sql: `SELECT ca.id::text AS id, ca.amount_minor::text AS amount_minor
                    FROM public.credit_adjustments ca
                   WHERE ca.tenant_id = $1::uuid
                     AND NOT EXISTS (
                       SELECT 1 FROM public.export_batch_items ebi
                        WHERE ebi.tenant_id = ca.tenant_id
                          AND ebi.credit_adjustment_id = ca.id
                     )
                   ORDER BY ca.created_at ASC, ca.id ASC`,
            params: [{ value: tenantId, pgType: "uuid" }],
          },
        ],
        "SELECT id, amount_minor FROM unbatched_credits",
      );

      if (unbatched.length === 0) {
        return {
          kind: "rejected",
          reason: {
            kind: "GuardFailed",
            guard: "nothingToSeal",
            detail: "No unbatched credit adjustments available to seal",
          },
        };
      }

      const adjustmentIds = unbatched.map((r) => r["id"] ?? "");
      let totalAmountMinor = 0n;
      for (const r of unbatched) {
        totalAmountMinor += parsePgBigInt(r["amount_minor"] ?? "0", "amount_minor");
      }

      const batchRows = await runEffect(
        effects.insert(
          "export_batches",
          { batch_code: input.batchCode, created_by: userId },
          { returning: ["id"] },
        ),
      );
      const batchId = batchRows[0]?.["id"];
      if (batchId === undefined || batchId === null) {
        return { kind: "rejected", reason: { kind: "NotFound" } };
      }

      await runEffect(
        effects.bulkInsert(
          "export_batch_items",
          ["export_batch_id", "credit_adjustment_id"],
          adjustmentIds.map((creditAdjustmentId) => ({
            export_batch_id: batchId,
            credit_adjustment_id: creditAdjustmentId,
          })),
        ),
      );

      const sealedRows = await queryCte(
        "w5.seal_and_emit_outbox",
        [
          {
            name: "sealed",
            writesTable: "export_batches",
            readsTables: [],
            hasReturning: true,
            sql: `UPDATE public.export_batches
                     SET sealed_at = pg_catalog.now()
                   WHERE tenant_id = $1::uuid AND id = $2::uuid
                  RETURNING id, batch_code, app.canonical_instant(NEW.sealed_at) AS sealed_at`,
            params: [
              { value: tenantId, pgType: "uuid" },
              { value: batchId, pgType: "uuid" },
            ],
          },
          {
            name: "emit_outbox",
            writesTable: "outbox_messages",
            readsTables: [],
            hasReturning: false, // ZERO RETURNING on sink!
            sql: `INSERT INTO public.outbox_messages (tenant_id, topic, payload_json)
                  SELECT $1::uuid,
                         'export.batch.sealed'::text,
                         pg_catalog.jsonb_build_object(
                           'tenantId', $1::uuid::text,
                           'batchId', s.id::text,
                           'batchCode', s.batch_code,
                           'itemCount', $2::int,
                           'totalAmountMinor', $3::text,
                           'sealedAt', s.sealed_at
                         )
                    FROM sealed s`,
            params: [
              { value: tenantId, pgType: "uuid" },
              { value: adjustmentIds.length, pgType: "int" },
              { value: totalAmountMinor.toString(), pgType: "text" },
            ],
          },
        ],
        "SELECT sealed_at FROM sealed",
      );

      const sealedAtRaw = sealedRows[0]?.["sealed_at"];
      if (sealedAtRaw === undefined || sealedAtRaw === null) {
        return { kind: "rejected", reason: { kind: "NotFound" } };
      }
      return {
        kind: "applied",
        value: {
          batchId,
          tenantId,
          batchCode: input.batchCode,
          itemCount: adjustmentIds.length,
          totalAmountMinor,
          sealedAt: assertCanonicalPgInstant(sealedAtRaw, "sealedAt"),
        } satisfies SealedExportBatchValue,
      };
    },
  });

// ---------------------------------------------------------------------------
// W6 — Edit Draft Proposal & Reconcile Line Items (`lockedTransition` + OCC
//      `StaleVersion` + Runtime `undefined`-omit + Scoped 3-Step / PG 18 `MERGE`)
// ---------------------------------------------------------------------------
export interface EditDraftProposalInput {
  readonly proposalId: string;
  readonly expectedVersion: number;
  readonly customerCode?: string;
  readonly title?: string;
  readonly notes?: string | null;
  readonly lines?: readonly ProposalLinePatchInput[];
  readonly reconcileMode?: "merge" | "three-step";
}

const editDraftSchema: StandardSchemaV1<EditDraftProposalInput> = {
  "~standard": {
    version: 1,
    vendor: "pgcanon-anti-todo",
    validate(raw) {
      const v = raw as Partial<EditDraftProposalInput> | null;
      if (
        !v ||
        typeof v.proposalId !== "string" ||
        typeof v.expectedVersion !== "number" ||
        !Number.isInteger(v.expectedVersion) ||
        v.expectedVersion < 1
      ) {
        return {
          issues: [{ path: ["expectedVersion"], message: "expectedVersion must be integer >= 1" }],
        };
      }
      if (v.lines !== undefined) {
        if (!Array.isArray(v.lines)) {
          return { issues: [{ path: ["lines"], message: "lines must be an array" }] };
        }
        const lineIssues: {
          readonly path: readonly (string | number)[];
          readonly message: string;
        }[] = [];
        for (let i = 0; i < v.lines.length; i += 1) {
          const line = v.lines[i];
          if (!(i in v.lines) || typeof line !== "object" || line === null) {
            lineIssues.push({
              path: ["lines", i],
              message: "Line item must be a valid object",
            });
          }
        }
        if (lineIssues.length > 0) {
          return { issues: lineIssues };
        }
      }
      return { value: v as EditDraftProposalInput };
    },
  },
};

export const editDraftProposalTransition = transition(antiTodoGraph, "w6.edit_draft_proposal")
  .scopes("tenant")
  .requiredRoles("owner", "member")
  .touchesTables("proposals", "proposal_lines")
  .input(editDraftSchema)
  .guards<EditProposalGuard>()
  .output(
    outputShape({
      proposalId: codecs.uuid,
      tenantId: codecs.uuid,
      customerCode: codecs.text,
      title: codecs.text,
      notes: nullableField(codecs.text),
      version: codecs.integer,
      totalMinor: codecs.bigint,
      creditedMinor: codecs.bigint,
      lineCount: codecs.integer,
      updatedAt: codecs.timestamptz,
    }),
  )
  .onConstraint({
    proposals_credited_le_total: "BelowCreditedAmount",
    proposals_frozen_after_draft: "ProposalFrozen",
    proposal_lines_parent_not_draft: "ProposalFrozen",
  })
  .locked({
    locks: ({ input }) => [
      {
        kind: "scopeLock",
        table: "proposals",
        where: { id: input.proposalId },
        strength: "FOR NO KEY UPDATE",
        assertExactlyOne: false,
        selectColumns: [
          "id",
          "customer_code",
          "title",
          "notes",
          "status",
          "version",
          "total_minor",
          "credited_minor",
          "updated_at",
        ],
      },
    ],
    loadState: async ({ lockedRows, read, runtime, input }) => {
      const p = lockedRows[0]?.[0];
      if (p === undefined) return null;
      // Load the complete line ID set via read.query() rather than a bounded
      // presentation projection so membership validation and lineCount never
      // truncate silently on proposals with >10,000 lines.
      const lineRows = await read.query<{ readonly id: string }>(
        `SELECT pl.id::text AS id
           FROM public.proposal_lines pl
          WHERE pl.tenant_id = $1::uuid
            AND pl.proposal_id = $2::uuid
          ORDER BY pl.position ASC, pl.id ASC`,
        [runtime.tenantId, input.proposalId],
      );
      return {
        id: p["id"] ?? "",
        customerCode: p["customer_code"] ?? "",
        title: p["title"] ?? "",
        notes: p["notes"] ?? null,
        status: statusCodec.decode(p["status"] ?? ""),
        version: Number.parseInt(p["version"] ?? "0", 10),
        totalMinor: parsePgBigInt(p["total_minor"] ?? "0", "totalMinor"),
        creditedMinor: parsePgBigInt(p["credited_minor"] ?? "0", "creditedMinor"),
        updatedAt: assertCanonicalPgInstant(p["updated_at"] ?? "", "updatedAt"),
        existingLineIds: lineRows.map((r) => r.id),
      };
    },
    decide: ({ state, input, runtime, effects }) => {
      const decision = decideEditDraftProposal({
        proposal: state,
        expectedVersion: input.expectedVersion,
        ...(input.customerCode !== undefined ? { customerCode: input.customerCode } : {}),
        ...(input.title !== undefined ? { title: input.title } : {}),
        ...(input.notes !== undefined ? { notes: input.notes } : {}),
        ...(input.lines !== undefined ? { lines: input.lines } : {}),
      });

      if (decision.kind === "stale") {
        return { kind: "staleVersion", expected: decision.expected, current: decision.current };
      }
      if (decision.kind === "invalid") {
        return { kind: "invalidInput", issues: decision.issues };
      }
      if (decision.kind === "guard") {
        return {
          kind: "guardFailed",
          guard: decision.guard,
          ...(decision.detail !== undefined ? { detail: decision.detail } : {}),
        };
      }

      const tenantId = runtime.tenantId ?? "";
      if (decision.isEmptyPatch) {
        return {
          kind: "apply",
          effects: [],
          buildValue: () => ({
            proposalId: state.id,
            tenantId,
            customerCode: decision.customerCode,
            title: decision.title,
            notes: decision.notes,
            version: decision.nextVersion,
            totalMinor: decision.totalMinor,
            creditedMinor: state.creditedMinor,
            lineCount: state.existingLineIds.length,
            updatedAt: state.updatedAt,
          }),
        };
      }

      const effectList: EffectNode[] = [];
      if (decision.linesToReconcile !== null) {
        effectList.push(
          effects.reconcileChildren("proposal_lines", {
            parentKey: { proposal_id: state.id },
            idColumn: "id",
            columns: [
              "position",
              "description",
              "qty_fixed4",
              "unit_price_minor",
              "line_total_minor",
              "internal_cost_minor",
              "margin_notes",
            ],
            rows: decision.linesToReconcile.map((l) => ({
              id: l.id,
              values: {
                position: l.position,
                description: l.description,
                qty_fixed4: l.qtyFixed4,
                unit_price_minor: l.unitPriceMinor,
                line_total_minor: l.lineTotalMinor,
                internal_cost_minor: l.internalCostMinor,
                margin_notes: l.marginNotes,
              },
            })),
            mode: input.reconcileMode ?? "three-step",
            deferConstraint: "proposal_lines_position_unique",
          }),
        );
      }

      const updateIdx = effectList.length;
      effectList.push(
        effects.update(
          "proposals",
          {
            customer_code: decision.customerCode,
            title: decision.title,
            notes: decision.notes,
            total_minor: decision.totalMinor,
            version: decision.nextVersion,
          },
          { id: state.id },
          {
            setExprs: { updated_at: expr.now() },
            expectedVersion: { column: "version", value: input.expectedVersion },
            returning: ["version", "total_minor", "credited_minor", "updated_at"],
          },
        ),
      );

      return {
        kind: "apply",
        effects: effectList,
        buildValue: ({ effectRows }) => {
          const upd = effectRows[updateIdx]?.[0];
          return {
            proposalId: state.id,
            tenantId,
            customerCode: decision.customerCode,
            title: decision.title,
            notes: decision.notes,
            version: Number.parseInt(upd?.["version"] ?? String(decision.nextVersion), 10),
            totalMinor: parsePgBigInt(
              upd?.["total_minor"] ?? decision.totalMinor.toString(),
              "totalMinor",
            ),
            creditedMinor: parsePgBigInt(
              upd?.["credited_minor"] ?? state.creditedMinor.toString(),
              "creditedMinor",
            ),
            lineCount:
              decision.linesToReconcile === null
                ? state.existingLineIds.length
                : decision.linesToReconcile.length,
            updatedAt: assertCanonicalPgInstant(
              upd?.["updated_at"] ?? state.updatedAt,
              "updatedAt",
            ),
          } satisfies EditedProposalValue;
        },
      };
    },
  });

// Convenience port-shaped runners for W3–W6
export async function runW3Transition(
  drivers: { readonly web: PgDriver; readonly worker: PgDriver },
  input: PostLedgerInput & { readonly scope: LedgerScope },
  opts?: TransitionRunOptions,
) {
  const { scope: rawScope, ...payload } = input;
  const driver = rawScope.kind === "tenant" ? drivers.web : drivers.worker;
  const scope =
    rawScope.kind === "tenant"
      ? asTenant(rawScope.tenantId, rawScope.userId)
      : asSystem(rawScope.actor).forTenant(rawScope.tenantId, rawScope.reason);
  return await apply(driver, postLedgerTransactionTransition, scope, payload, opts);
}

export async function runW4Transition(
  webDriver: PgDriver,
  input: IssueCreditInput & { readonly tenantId: string; readonly userId: string },
  opts?: TransitionRunOptions,
) {
  const { tenantId, userId, ...payload } = input;
  return await apply(
    webDriver,
    issueCreditAdjustmentTransition,
    asTenant(tenantId, userId),
    payload,
    opts,
  );
}

export async function runW4CanIssueCredit(
  webDriver: PgDriver,
  input: { readonly tenantId: string; readonly userId: string; readonly proposalId: string },
) {
  return await can(
    webDriver,
    issueCreditAdjustmentTransition,
    asTenant(input.tenantId, input.userId),
    { proposalId: input.proposalId },
  );
}

export async function runW4CanApplyIssueCredit(
  webDriver: PgDriver,
  input: IssueCreditInput & { readonly tenantId: string; readonly userId: string },
) {
  const { tenantId, userId, ...payload } = input;
  return await canApply(
    webDriver,
    issueCreditAdjustmentTransition,
    asTenant(tenantId, userId),
    payload,
  );
}

export async function runW5Transition(
  webDriver: PgDriver,
  input: SealExportBatchInput & { readonly tenantId: string; readonly userId: string },
  opts?: TransitionRunOptions,
) {
  const { tenantId, userId, ...payload } = input;
  return await apply(
    webDriver,
    sealExportBatchTransition,
    asTenant(tenantId, userId),
    payload,
    opts,
  );
}

export async function runW6Transition(
  webDriver: PgDriver,
  input: EditDraftProposalInput & { readonly tenantId: string; readonly userId: string },
  opts?: TransitionRunOptions,
) {
  const { tenantId, userId, ...payload } = input;
  return await apply(
    webDriver,
    editDraftProposalTransition,
    asTenant(tenantId, userId),
    payload,
    opts,
  );
}
