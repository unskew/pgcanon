/**
 * Core invariant: Deterministic `seedScenario` helper populates realistic multi-tenant
 * fixtures via `migrator` across all 17 Iteration 0a/0b tables (honoring all real
 * triggers and constraints; never disabling triggers or using replica mode).
 */

import type { PgDriver } from "@pgcanon/kernel";
import type { AccountType, ProposalStatus, TenantRole } from "./port.js";
import { roundLineTotalMinor } from "./port.js";

export interface SeedUserSpec {
  readonly id?: string;
  readonly email: string;
  readonly name: string;
}

export interface SeedTenantSpec {
  readonly id?: string;
  readonly name: string;
  readonly createdByKey: string;
  readonly members: readonly { readonly userKey: string; readonly role: TenantRole }[];
}

export interface SeedInvitationSpec {
  readonly tenantKey: string;
  readonly email: string;
  readonly role: TenantRole;
  readonly token: string;
  readonly createdByKey: string;
  readonly expiresInSeconds: number;
  readonly status?: "pending" | "revoked";
}

export interface SeedWebhookSpec {
  readonly provider: string;
  readonly eventId: string;
  readonly payload: Record<string, unknown>;
  /** Positive age in days (uses migrator's backfill allowance without bypassing triggers). */
  readonly ageDays?: number;
}

export interface SeedOutboxSpec {
  readonly tenantKey: string;
  readonly topic: string;
  readonly payload: Record<string, unknown>;
  readonly status?: "pending" | "delivered" | "failed";
  readonly availableOffsetSeconds?: number;
  readonly ageDays?: number;
}

export interface SeedLedgerAccountSpec {
  readonly tenantKey: string;
  readonly code: string;
  readonly name: string;
  readonly type: AccountType;
  readonly currency: string;
  readonly archived?: boolean;
}

export interface SeedProposalLineSpec {
  readonly position: number;
  readonly description: string;
  readonly qtyFixed4: bigint;
  readonly unitPriceMinor: bigint;
  readonly internalCostMinor?: bigint | null;
  readonly marginNotes?: string | null;
}

export interface SeedProposalSpec {
  readonly tenantKey: string;
  readonly customerCode: string;
  readonly title: string;
  readonly notes?: string | null;
  readonly status?: ProposalStatus;
  readonly shareToken?: string;
  readonly createdByKey: string;
  readonly lines: readonly SeedProposalLineSpec[];
}

export interface SeedCreditAdjustmentSpec {
  readonly tenantKey: string;
  readonly proposalKey: string;
  readonly amountMinor: bigint;
  readonly reason: string;
  readonly supersedesKey?: string;
  readonly createdByKey: string;
}

export interface SeedScenarioInput<
  TUserKeys extends string = string,
  TTenantKeys extends string = string,
  TInvitationKeys extends string = string,
  TAccountKeys extends string = string,
  TProposalKeys extends string = string,
  TCreditKeys extends string = string,
> {
  readonly users: Readonly<Record<TUserKeys, SeedUserSpec>>;
  readonly tenants?: Readonly<Record<TTenantKeys, SeedTenantSpec>>;
  readonly invitations?: Readonly<Record<TInvitationKeys, SeedInvitationSpec>>;
  readonly webhooks?: readonly SeedWebhookSpec[];
  readonly outbox?: readonly SeedOutboxSpec[];
  readonly ledgerAccounts?: Readonly<Record<TAccountKeys, SeedLedgerAccountSpec>>;
  readonly proposals?: Readonly<Record<TProposalKeys, SeedProposalSpec>>;
  readonly creditAdjustments?: Readonly<Record<TCreditKeys, SeedCreditAdjustmentSpec>>;
}

export interface SeededUser {
  readonly id: string;
  readonly email: string;
  readonly name: string;
}

export interface SeededTenant {
  readonly id: string;
  readonly name: string;
}

export interface SeededInvitation {
  readonly id: string;
  readonly tenantId: string;
  readonly token: string;
}

export interface SeededLedgerAccount {
  readonly id: string;
  readonly tenantId: string;
  readonly code: string;
  readonly currency: string;
}

export interface SeededProposal {
  readonly id: string;
  readonly tenantId: string;
  readonly totalMinor: bigint;
  readonly lineIds: readonly string[];
  readonly shareToken?: string;
}

export interface SeededCreditAdjustment {
  readonly id: string;
  readonly tenantId: string;
  readonly proposalId: string;
  readonly amountMinor: bigint;
}

export interface SeededScenario<
  TUserKeys extends string = string,
  TTenantKeys extends string = string,
  TInvitationKeys extends string = string,
  TAccountKeys extends string = string,
  TProposalKeys extends string = string,
  TCreditKeys extends string = string,
> {
  readonly users: Readonly<Record<TUserKeys, SeededUser>>;
  readonly tenants: Readonly<Record<TTenantKeys, SeededTenant>>;
  readonly invitations: Readonly<Record<TInvitationKeys, SeededInvitation>>;
  readonly ledgerAccounts: Readonly<Record<TAccountKeys, SeededLedgerAccount>>;
  readonly proposals: Readonly<Record<TProposalKeys, SeededProposal>>;
  readonly creditAdjustments: Readonly<Record<TCreditKeys, SeededCreditAdjustment>>;
  readonly webhookIds: readonly string[];
  readonly outboxIds: readonly string[];
}

export async function seedScenario<
  const TUserKeys extends string,
  const TTenantKeys extends string = never,
  const TInvitationKeys extends string = never,
  const TAccountKeys extends string = never,
  const TProposalKeys extends string = never,
  const TCreditKeys extends string = never,
>(
  migratorDriver: PgDriver,
  spec: SeedScenarioInput<
    TUserKeys,
    TTenantKeys,
    TInvitationKeys,
    TAccountKeys,
    TProposalKeys,
    TCreditKeys
  >,
): Promise<
  SeededScenario<TUserKeys, TTenantKeys, TInvitationKeys, TAccountKeys, TProposalKeys, TCreditKeys>
> {
  const conn = await migratorDriver.connect();
  const users: Record<string, SeededUser> = {};
  const tenants: Record<string, SeededTenant> = {};
  const invitations: Record<string, SeededInvitation> = {};
  const ledgerAccounts: Record<string, SeededLedgerAccount> = {};
  const proposals: Record<string, SeededProposal> = {};
  const creditAdjustments: Record<string, SeededCreditAdjustment> = {};
  const webhookIds: string[] = [];
  const outboxIds: string[] = [];

  try {
    await conn.query("BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE");

    for (const [key, userSpec] of Object.entries<SeedUserSpec>(spec.users)) {
      const normalizedEmail = userSpec.email.trim().toLowerCase();
      const res =
        userSpec.id !== undefined
          ? await conn.query<{ readonly id: string }>(
              `INSERT INTO public.users (id, email, name)
               VALUES ($1::uuid, $2::text, $3::text)
               RETURNING id::text AS id`,
              [userSpec.id, normalizedEmail, userSpec.name],
            )
          : await conn.query<{ readonly id: string }>(
              `INSERT INTO public.users (email, name)
               VALUES ($1::text, $2::text)
               RETURNING id::text AS id`,
              [normalizedEmail, userSpec.name],
            );
      const id = res.rows[0]?.id;
      if (id === undefined) {
        throw new Error(`Failed to seed user ${key}`);
      }
      users[key] = { id, email: normalizedEmail, name: userSpec.name };
    }

    if (spec.tenants !== undefined) {
      for (const [key, tenantSpec] of Object.entries<SeedTenantSpec>(spec.tenants)) {
        const creator = users[tenantSpec.createdByKey];
        if (creator === undefined) {
          throw new Error(`Unknown createdByKey ${tenantSpec.createdByKey} for tenant ${key}`);
        }

        await conn.query("SET CONSTRAINTS public.tenants_last_owner DEFERRED");

        const res =
          tenantSpec.id !== undefined
            ? await conn.query<{ readonly id: string }>(
                `INSERT INTO public.tenants (id, name, created_by, owner_count)
                 VALUES ($1::uuid, $2::text, $3::uuid, 0)
                 RETURNING id::text AS id`,
                [tenantSpec.id, tenantSpec.name, creator.id],
              )
            : await conn.query<{ readonly id: string }>(
                `INSERT INTO public.tenants (name, created_by, owner_count)
                 VALUES ($1::text, $2::uuid, 0)
                 RETURNING id::text AS id`,
                [tenantSpec.name, creator.id],
              );
        const tenantId = res.rows[0]?.id;
        if (tenantId === undefined) {
          throw new Error(`Failed to seed tenant ${key}`);
        }
        tenants[key] = { id: tenantId, name: tenantSpec.name };

        for (const member of tenantSpec.members) {
          const user = users[member.userKey];
          if (user === undefined) {
            throw new Error(`Unknown userKey ${member.userKey} for tenant ${key}`);
          }
          await conn.query(
            `INSERT INTO public.tenant_members (tenant_id, user_id, role)
             VALUES ($1::uuid, $2::uuid, $3::text)`,
            [tenantId, user.id, member.role],
          );
        }

        await conn.query("SET CONSTRAINTS public.tenants_last_owner IMMEDIATE");
      }
    }

    if (spec.invitations !== undefined) {
      for (const [key, invSpec] of Object.entries<SeedInvitationSpec>(spec.invitations)) {
        const tenant = tenants[invSpec.tenantKey];
        const creator = users[invSpec.createdByKey];
        if (tenant === undefined || creator === undefined) {
          throw new Error(`Invalid tenantKey/createdByKey on invitation ${key}`);
        }
        const res = await conn.query<{ readonly id: string }>(
          `INSERT INTO public.tenant_invitations (
             tenant_id, token_hash, email, role, expires_at, created_by
           )
           VALUES (
             $1::uuid,
             app.sha256_hex($2::text),
             $3::text,
             $4::text,
             pg_catalog.now() + ($5::int * interval '1 second'),
             $6::uuid
           )
           RETURNING id::text AS id`,
          [
            tenant.id,
            invSpec.token,
            invSpec.email.trim().toLowerCase(),
            invSpec.role,
            invSpec.expiresInSeconds,
            creator.id,
          ],
        );
        const id = res.rows[0]?.id;
        if (id === undefined) {
          throw new Error(`Failed to seed invitation ${key}`);
        }
        if (invSpec.status === "revoked") {
          await conn.query(
            `UPDATE public.tenant_invitations
                SET status = 'revoked', revoked_at = pg_catalog.now()
              WHERE tenant_id = $1::uuid AND id = $2::uuid`,
            [tenant.id, id],
          );
        }
        invitations[key] = { id, tenantId: tenant.id, token: invSpec.token };
      }
    }

    if (spec.webhooks !== undefined) {
      for (const wh of spec.webhooks) {
        const res = await conn.query<{ readonly id: string }>(
          `INSERT INTO public.webhook_events (provider, event_id, payload_json, received_at)
           VALUES (
             $1::text,
             $2::text,
             $3::jsonb,
             pg_catalog.now() - ($4::int * interval '1 day')
           )
           RETURNING id::text AS id`,
          [wh.provider, wh.eventId, JSON.stringify(wh.payload), wh.ageDays ?? 0],
        );
        const id = res.rows[0]?.id;
        if (id !== undefined) {
          webhookIds.push(id);
        }
      }
    }

    if (spec.outbox !== undefined) {
      for (const msg of spec.outbox) {
        const tenant = tenants[msg.tenantKey];
        if (tenant === undefined) {
          throw new Error(`Unknown tenantKey ${msg.tenantKey} on outbox seed`);
        }
        const status = msg.status ?? "pending";
        const deliveredAtExpr = status === "delivered" ? "pg_catalog.now()" : "NULL";
        const res = await conn.query<{ readonly id: string }>(
          `INSERT INTO public.outbox_messages (
             tenant_id, topic, payload_json, status, available_at, delivered_at, created_at
           )
           VALUES (
             $1::uuid,
             $2::text,
             $3::jsonb,
             $4::text,
             pg_catalog.now() + ($5::int * interval '1 second'),
             ${deliveredAtExpr},
             pg_catalog.now() - ($6::int * interval '1 day')
           )
           RETURNING id::text AS id`,
          [
            tenant.id,
            msg.topic,
            JSON.stringify(msg.payload),
            status,
            msg.availableOffsetSeconds ?? 0,
            msg.ageDays ?? 0,
          ],
        );
        const id = res.rows[0]?.id;
        if (id !== undefined) {
          outboxIds.push(id);
        }
      }
    }

    if (spec.ledgerAccounts !== undefined) {
      for (const [key, accSpec] of Object.entries<SeedLedgerAccountSpec>(spec.ledgerAccounts)) {
        const tenant = tenants[accSpec.tenantKey];
        if (tenant === undefined) {
          throw new Error(`Unknown tenantKey ${accSpec.tenantKey} for ledger account ${key}`);
        }
        const archivedExpr = accSpec.archived ? "pg_catalog.now()" : "NULL";
        const res = await conn.query<{ readonly id: string }>(
          `INSERT INTO public.ledger_accounts (tenant_id, code, name, type, currency, archived_at)
           VALUES ($1::uuid, $2::text, $3::text, $4::text, $5::text, ${archivedExpr})
           RETURNING id::text AS id`,
          [tenant.id, accSpec.code, accSpec.name, accSpec.type, accSpec.currency],
        );
        const id = res.rows[0]?.id;
        if (id === undefined) {
          throw new Error(`Failed to seed ledger account ${key}`);
        }
        ledgerAccounts[key] = {
          id,
          tenantId: tenant.id,
          code: accSpec.code,
          currency: accSpec.currency,
        };
      }
    }

    if (spec.proposals !== undefined) {
      for (const [key, propSpec] of Object.entries<SeedProposalSpec>(spec.proposals)) {
        const tenant = tenants[propSpec.tenantKey];
        const creator = users[propSpec.createdByKey];
        if (tenant === undefined || creator === undefined) {
          throw new Error(`Invalid tenantKey/createdByKey for proposal ${key}`);
        }

        let totalMinor = 0n;
        const computedLines = propSpec.lines.map((line) => {
          const lineTotal = roundLineTotalMinor(line.qtyFixed4, line.unitPriceMinor);
          totalMinor += lineTotal;
          return { ...line, lineTotalMinor: lineTotal };
        });

        const propRes = await conn.query<{ readonly id: string }>(
          `INSERT INTO public.proposals (
             tenant_id, customer_code, title, notes, status, version, total_minor,
             share_token_hash, created_by
           )
           VALUES (
             $1::uuid,
             $2::text,
             $3::text,
             $4::text,
             'draft',
             1,
             $5::bigint,
             CASE WHEN $6::text IS NULL THEN NULL ELSE app.sha256_hex($6::text) END,
             $7::uuid
           )
           RETURNING id::text AS id`,
          [
            tenant.id,
            propSpec.customerCode,
            propSpec.title,
            propSpec.notes ?? null,
            totalMinor.toString(),
            propSpec.shareToken ?? null,
            creator.id,
          ],
        );
        const proposalId = propRes.rows[0]?.id;
        if (proposalId === undefined) {
          throw new Error(`Failed to seed proposal ${key}`);
        }

        const lineIds: string[] = [];
        for (const line of computedLines) {
          const lineRes = await conn.query<{ readonly id: string }>(
            `INSERT INTO public.proposal_lines (
               tenant_id, proposal_id, position, description, qty_fixed4,
               unit_price_minor, line_total_minor, internal_cost_minor, margin_notes
             )
             VALUES (
               $1::uuid, $2::uuid, $3::int, $4::text, $5::bigint,
               $6::bigint, $7::bigint, $8::bigint, $9::text
             )
             RETURNING id::text AS id`,
            [
              tenant.id,
              proposalId,
              line.position,
              line.description,
              line.qtyFixed4.toString(),
              line.unitPriceMinor.toString(),
              line.lineTotalMinor.toString(),
              line.internalCostMinor === undefined || line.internalCostMinor === null
                ? null
                : line.internalCostMinor.toString(),
              line.marginNotes ?? null,
            ],
          );
          const lineId = lineRes.rows[0]?.id;
          if (lineId !== undefined) {
            lineIds.push(lineId);
          }
        }

        // Advance status cleanly through the real state machine if requested.
        if (propSpec.status === "sent" || propSpec.status === "approved") {
          await conn.query(
            "UPDATE public.proposals SET status = 'sent' WHERE tenant_id = $1::uuid AND id = $2::uuid",
            [tenant.id, proposalId],
          );
        }
        if (propSpec.status === "approved") {
          await conn.query(
            "UPDATE public.proposals SET status = 'approved' WHERE tenant_id = $1::uuid AND id = $2::uuid",
            [tenant.id, proposalId],
          );
        }

        proposals[key] = {
          id: proposalId,
          tenantId: tenant.id,
          totalMinor,
          lineIds,
          ...(propSpec.shareToken !== undefined ? { shareToken: propSpec.shareToken } : {}),
        };
      }
    }

    if (spec.creditAdjustments !== undefined) {
      for (const [key, adjSpec] of Object.entries<SeedCreditAdjustmentSpec>(
        spec.creditAdjustments,
      )) {
        const tenant = tenants[adjSpec.tenantKey];
        const proposal = proposals[adjSpec.proposalKey];
        const creator = users[adjSpec.createdByKey];
        if (tenant === undefined || proposal === undefined || creator === undefined) {
          throw new Error(`Invalid keys for creditAdjustment ${key}`);
        }
        const supersedesId =
          adjSpec.supersedesKey !== undefined ? creditAdjustments[adjSpec.supersedesKey]?.id : null;
        if (adjSpec.supersedesKey !== undefined && supersedesId === undefined) {
          throw new Error(`Unknown supersedesKey ${adjSpec.supersedesKey} on ${key}`);
        }

        const res = await conn.query<{ readonly id: string }>(
          `INSERT INTO public.credit_adjustments (
             tenant_id, proposal_id, amount_minor, reason, supersedes_id, created_by
           )
           VALUES ($1::uuid, $2::uuid, $3::bigint, $4::text, $5::uuid, $6::uuid)
           RETURNING id::text AS id`,
          [
            tenant.id,
            proposal.id,
            adjSpec.amountMinor.toString(),
            adjSpec.reason,
            supersedesId ?? null,
            creator.id,
          ],
        );
        const id = res.rows[0]?.id;
        if (id === undefined) {
          throw new Error(`Failed to seed credit adjustment ${key}`);
        }
        creditAdjustments[key] = {
          id,
          tenantId: tenant.id,
          proposalId: proposal.id,
          amountMinor: adjSpec.amountMinor,
        };
      }
    }

    await conn.query("COMMIT");
    return {
      users: users as Readonly<Record<TUserKeys, SeededUser>>,
      tenants: tenants as Readonly<Record<TTenantKeys, SeededTenant>>,
      invitations: invitations as Readonly<Record<TInvitationKeys, SeededInvitation>>,
      ledgerAccounts: ledgerAccounts as Readonly<Record<TAccountKeys, SeededLedgerAccount>>,
      proposals: proposals as Readonly<Record<TProposalKeys, SeededProposal>>,
      creditAdjustments: creditAdjustments as Readonly<Record<TCreditKeys, SeededCreditAdjustment>>,
      webhookIds,
      outboxIds,
    };
  } catch (error) {
    await conn.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    conn.release();
  }
}
