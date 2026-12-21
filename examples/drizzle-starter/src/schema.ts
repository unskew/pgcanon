/**
 * Plain Drizzle ORM schema for the standalone Graph-free billing starter.
 * Zero pgcanon runtime imports — PostgreSQL remains the source of truth.
 */

import { relations, sql } from "drizzle-orm";
import {
  bigint,
  foreignKey,
  integer,
  jsonb,
  pgTable,
  primaryKey,
  text,
  timestamp,
  unique,
  uuid,
} from "drizzle-orm/pg-core";

export const tenants = pgTable("tenants", {
  id: uuid("id").primaryKey().default(sql`pg_catalog.gen_random_uuid()`),
  name: text("name").notNull(),
  ownerCount: integer("owner_count").notNull().default(1),
  createdAt: timestamp("created_at", { withTimezone: true, mode: "string" })
    .notNull()
    .default(sql`pg_catalog.now()`),
  updatedAt: timestamp("updated_at", { withTimezone: true, mode: "string" })
    .notNull()
    .default(sql`pg_catalog.now()`),
});

export const tenantMembers = pgTable(
  "tenant_members",
  {
    tenantId: uuid("tenant_id")
      .notNull()
      .references(() => tenants.id, { onDelete: "restrict" }),
    userId: uuid("user_id").notNull(),
    role: text("role").notNull(),
    createdAt: timestamp("created_at", { withTimezone: true, mode: "string" })
      .notNull()
      .default(sql`pg_catalog.now()`),
  },
  (table) => [primaryKey({ columns: [table.tenantId, table.userId] })],
);

export const wallets = pgTable(
  "wallets",
  {
    tenantId: uuid("tenant_id")
      .notNull()
      .references(() => tenants.id, { onDelete: "restrict" }),
    id: uuid("id").notNull().default(sql`pg_catalog.gen_random_uuid()`),
    code: text("code").notNull(),
    balanceMinor: bigint("balance_minor", { mode: "bigint" }).notNull(),
    version: integer("version").notNull().default(1),
    createdAt: timestamp("created_at", { withTimezone: true, mode: "string" })
      .notNull()
      .default(sql`pg_catalog.now()`),
    updatedAt: timestamp("updated_at", { withTimezone: true, mode: "string" })
      .notNull()
      .default(sql`pg_catalog.now()`),
  },
  (table) => [
    primaryKey({ columns: [table.tenantId, table.id] }),
    unique("wallets_tenant_code_unique").on(table.tenantId, table.code),
  ],
);

export const walletEvents = pgTable(
  "wallet_events",
  {
    tenantId: uuid("tenant_id")
      .notNull()
      .references(() => tenants.id, { onDelete: "restrict" }),
    id: uuid("id").notNull().default(sql`pg_catalog.gen_random_uuid()`),
    walletId: uuid("wallet_id").notNull(),
    deltaMinor: bigint("delta_minor", { mode: "bigint" }).notNull(),
    reason: text("reason").notNull(),
    createdAt: timestamp("created_at", { withTimezone: true, mode: "string" })
      .notNull()
      .default(sql`pg_catalog.now()`),
  },
  (table) => [
    primaryKey({ columns: [table.tenantId, table.id] }),
    foreignKey({
      name: "wallet_events_wallet_fk",
      columns: [table.tenantId, table.walletId],
      foreignColumns: [wallets.tenantId, wallets.id],
    }).onDelete("restrict"),
  ],
);

export const webhookOutbox = pgTable(
  "webhook_outbox",
  {
    tenantId: uuid("tenant_id")
      .notNull()
      .references(() => tenants.id, { onDelete: "restrict" }),
    id: uuid("id").notNull().default(sql`pg_catalog.gen_random_uuid()`),
    topic: text("topic").notNull(),
    payloadJson: jsonb("payload_json").notNull(),
    status: text("status").notNull().default("pending"),
    attempts: integer("attempts").notNull().default(0),
    leaseEpoch: uuid("lease_epoch"),
    availableAt: timestamp("available_at", { withTimezone: true, mode: "string" })
      .notNull()
      .default(sql`pg_catalog.now()`),
    deliveredAt: timestamp("delivered_at", { withTimezone: true, mode: "string" }),
    updatedAt: timestamp("updated_at", { withTimezone: true, mode: "string" })
      .notNull()
      .default(sql`pg_catalog.now()`),
  },
  (table) => [primaryKey({ columns: [table.tenantId, table.id] })],
);

export const walletsRelations = relations(wallets, ({ many }) => ({
  events: many(walletEvents),
}));

export const walletEventsRelations = relations(walletEvents, ({ one }) => ({
  wallet: one(wallets, {
    fields: [walletEvents.tenantId, walletEvents.walletId],
    references: [wallets.tenantId, wallets.id],
  }),
}));

export const billingSchema = {
  tenants,
  tenantMembers,
  wallets,
  walletEvents,
  webhookOutbox,
  walletsRelations,
  walletEventsRelations,
};
