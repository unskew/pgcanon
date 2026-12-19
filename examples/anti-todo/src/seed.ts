/**
 * Core invariant: Deterministic `seedScenario` helper populates realistic multi-tenant
 * fixtures via `migrator` (honoring all real triggers and constraints; never disabling
 * triggers or using `session_replication_role = replica`).
 */

import type { PgDriver } from "@pgcanon/kernel";
import type { TenantRole } from "./port.js";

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

export interface SeedScenarioInput<
  TUserKeys extends string = string,
  TTenantKeys extends string = string,
  TInvitationKeys extends string = string,
> {
  readonly users: Readonly<Record<TUserKeys, SeedUserSpec>>;
  readonly tenants?: Readonly<Record<TTenantKeys, SeedTenantSpec>>;
  readonly invitations?: Readonly<Record<TInvitationKeys, SeedInvitationSpec>>;
  readonly webhooks?: readonly SeedWebhookSpec[];
  readonly outbox?: readonly SeedOutboxSpec[];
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

export interface SeededScenario<
  TUserKeys extends string = string,
  TTenantKeys extends string = string,
  TInvitationKeys extends string = string,
> {
  readonly users: Readonly<Record<TUserKeys, SeededUser>>;
  readonly tenants: Readonly<Record<TTenantKeys, SeededTenant>>;
  readonly invitations: Readonly<Record<TInvitationKeys, SeededInvitation>>;
  readonly webhookIds: readonly string[];
  readonly outboxIds: readonly string[];
}

export async function seedScenario<
  const TUserKeys extends string,
  const TTenantKeys extends string = never,
  const TInvitationKeys extends string = never,
>(
  migratorDriver: PgDriver,
  spec: SeedScenarioInput<TUserKeys, TTenantKeys, TInvitationKeys>,
): Promise<SeededScenario<TUserKeys, TTenantKeys, TInvitationKeys>> {
  const conn = await migratorDriver.connect();
  const users: Record<string, SeededUser> = {};
  const tenants: Record<string, SeededTenant> = {};
  const invitations: Record<string, SeededInvitation> = {};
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

        // Defer tenants_last_owner strictly across tenant + initial members insert, then verify immediately.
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

    await conn.query("COMMIT");
    return {
      users: users as Readonly<Record<TUserKeys, SeededUser>>,
      tenants: tenants as Readonly<Record<TTenantKeys, SeededTenant>>,
      invitations: invitations as Readonly<Record<TInvitationKeys, SeededInvitation>>,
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
