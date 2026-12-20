/**
 * Core invariant: Pure + live PostgreSQL 18 proof for Slice 2 `Projection` / `expr`
 * extensions (`like`, `ilike`, `case`, `jsonGet`, `jsonText`, `jsonContains`,
 * `min`, `max`, `distinctOn`, `groupBy`, `having`), fail-closed `visibleTo` and
 * scope-weaving invariants across all new AST nodes and clauses, and exact
 * DB-stamped canonical `PgInstant` returns from `completeQueueItem`.
 */

import { afterAll, beforeAll, describe, expect, expectTypeOf, inject, it } from "vitest";
import { emitKernelBootstrapSql } from "../src/bootstrap-sql.js";
import { assertCanonicalPgInstant } from "../src/canonical-json.js";
import { codecs } from "../src/codecs.js";
import { createPgDriver, type PgDriver } from "../src/driver.js";
import { emitCatalogGuards } from "../src/emit-guards.js";
import { isPgCanonInvariantError } from "../src/errors.js";
import { claimQueueBatch, completeQueueItem } from "../src/exec-queues.js";
import { run } from "../src/exec-read.js";
import { expr } from "../src/expr.js";
import { col, defineGraph, defineTable } from "../src/graph.js";
import { defineProjection } from "../src/projection.js";
import { asShareToken, asSystem, asTenant } from "../src/scopes.js";
import {
  type ClonedDatabaseHandle,
  cloneTemplateDatabase,
  prepareTemplateDatabase,
  type TemplateDatabaseHandle,
} from "../src/testing/index.js";

const DEFINER_SP = ["pg_catalog", "app", "pg_temp"] as const;
const TENANT_ID = "01970000-0000-7000-8000-000000000010";
const OTHER_TENANT_ID = "01970000-0000-7000-8000-000000000020";
const USER_ID = "01970000-0000-7000-8000-000000000001";
const ACCT_A = "01970000-0000-7000-8000-000000000101";
const ACCT_B = "01970000-0000-7000-8000-000000000102";
const PROP_1 = "01970000-0000-7000-8000-000000000201";
const PROP_2 = "01970000-0000-7000-8000-000000000202";
const PROP_3 = "01970000-0000-7000-8000-000000000203";
const PROP_4 = "01970000-0000-7000-8000-000000000204";
const LINE_1 = "01970000-0000-7000-8000-000000000301";
const LINE_2 = "01970000-0000-7000-8000-000000000302";
const LINE_3 = "01970000-0000-7000-8000-000000000303";
const QUEUE_1 = "01970000-0000-7000-8000-000000000401";

function expectInvariantCode(fn: () => unknown, code: string): void {
  try {
    fn();
    expect.unreachable(`Expected PgCanonInvariantError("${code}")`);
  } catch (err) {
    expect(isPgCanonInvariantError(err) && err.code === code, `Got: ${String(err)}`).toBe(true);
  }
}

const extTables = {
  proposals: defineTable("proposals", {
    schema: "app",
    scope: { kind: "tenant", tokenPolicy: "share" },
    lifecycle: { kind: "mutable" },
    columns: {
      tenant_id: col.uuid(),
      id: col.uuid().default(),
      account_id: col.uuid(),
      title: col.text(),
      amount_minor: col.bigint(),
      meta: col.jsonb(),
      secret_note: col.text().nullable().sensitive(),
      secret_meta: col.jsonb().nullable().sensitive().visibleTo(["tenant:owner", "tenant:member"]),
      internal_note: col.text().nullable().visibleTo(["tenant:owner", "tenant:member"]),
      internal_cost: col.bigint().nullable().visibleTo(["tenant:owner", "tenant:member"]),
      created_at: col.timestamptz().default(),
    },
    primaryKey: ["tenant_id", "id"],
    grants: { app_web: { select: true } },
  }),
  proposal_lines: defineTable("proposal_lines", {
    schema: "app",
    scope: { kind: "tenant", tokenPolicy: "share" },
    lifecycle: { kind: "mutable" },
    columns: {
      tenant_id: col.uuid(),
      id: col.uuid().default(),
      proposal_id: col.uuid(),
      label: col.text(),
      position: col.integer(),
    },
    primaryKey: ["tenant_id", "id"],
    grants: { app_web: { select: true } },
    foreignKeys: [
      {
        name: "proposal_lines_proposal_fk",
        columns: ["tenant_id", "proposal_id"],
        referencesTable: "proposals",
        referencesColumns: ["tenant_id", "id"],
        onDelete: "CASCADE",
      },
    ],
  }),
  delivery_queue: defineTable("delivery_queue", {
    schema: "app",
    scope: { kind: "world", readPolicy: "custom" },
    lifecycle: {
      kind: "queue",
      claimable: true,
      mode: "appendOnly",
      retentionDays: 14,
      ageColumn: "created_at",
      mutableDeliveryColumns: ["status", "attempts", "available_at", "delivered_at", "updated_at"],
      pruneFunction: "app.prune_delivery_queue",
    },
    columns: {
      id: col.uuid().default(),
      status: col.enum("pending", "processing", "delivered", "failed").default(),
      attempts: col.integer().default(),
      available_at: col.timestamptz().default(),
      delivered_at: col.timestamptz().nullable(),
      updated_at: col.timestamptz().default(),
      created_at: col.timestamptz().default(),
    },
    primaryKey: ["id"],
    grants: {
      app_worker: {
        select: true,
        update: ["status", "attempts", "available_at", "delivered_at", "updated_at"],
      },
      retention_owner: { select: true, delete: true },
    },
    checks: [{ name: "delivery_queue_status_check" }],
  }),
  _scope_secret: defineTable("_scope_secret", {
    schema: "app",
    owner: "invariant_owner",
    scope: { kind: "system" },
    lifecycle: { kind: "mutable" },
    columns: { id: col.smallint(), secret: col.bytea() },
    primaryKey: ["id"],
    grants: {},
    checks: [{ name: "_scope_secret_singleton" }, { name: "_scope_secret_length" }],
  }),
  _system_audit_secret: defineTable("_system_audit_secret", {
    schema: "app",
    owner: "audit_writer",
    scope: { kind: "system" },
    lifecycle: { kind: "mutable" },
    columns: { id: col.smallint(), secret: col.bytea() },
    primaryKey: ["id"],
    grants: {},
    checks: [{ name: "_system_audit_secret_singleton" }, { name: "_system_audit_secret_length" }],
  }),
};

const extRoles = [
  {
    name: "migrator",
    login: true,
    bypassRls: true,
    settings: {
      TimeZone: "UTC",
      DateStyle: "ISO, YMD",
      IntervalStyle: "iso_8601",
      bytea_output: "hex",
      extra_float_digits: "1",
    },
  },
  {
    name: "app_web",
    login: true,
    bypassRls: false,
    settings: {
      TimeZone: "UTC",
      DateStyle: "ISO, YMD",
      IntervalStyle: "iso_8601",
      bytea_output: "hex",
      extra_float_digits: "1",
      lock_timeout: "3s",
      statement_timeout: "10s",
      transaction_timeout: "30s",
      idle_in_transaction_session_timeout: "10s",
    },
  },
  {
    name: "app_worker",
    login: true,
    bypassRls: false,
    settings: {
      TimeZone: "UTC",
      DateStyle: "ISO, YMD",
      IntervalStyle: "iso_8601",
      bytea_output: "hex",
      extra_float_digits: "1",
      lock_timeout: "5s",
      statement_timeout: "30s",
      transaction_timeout: "60s",
      idle_in_transaction_session_timeout: "15s",
    },
  },
  { name: "invariant_owner", login: false, bypassRls: false },
  { name: "audit_writer", login: false, bypassRls: false },
  { name: "retention_owner", login: false, bypassRls: false },
  { name: "purge_owner", login: false, bypassRls: false },
  { name: "search_owner", login: false, bypassRls: true },
] as const;

const extGraph = defineGraph(extTables)
  .relations({
    proposals: {
      lines: {
        kind: "many",
        fromTable: "proposals",
        fromColumns: ["tenant_id", "id"],
        toTable: "proposal_lines",
        toColumns: ["tenant_id", "proposal_id"],
      },
    },
  })
  .roles(extRoles)
  .functions([
    {
      schema: "app",
      name: "web_scope_proven",
      argTypes: [],
      owner: "invariant_owner",
      securityDefiner: true,
      searchPath: DEFINER_SP,
      executeRoles: ["app_web", "search_owner"],
    },
    {
      schema: "app",
      name: "enter_tenant_user",
      argTypes: ["uuid", "uuid", "text[]"],
      owner: "invariant_owner",
      securityDefiner: true,
      searchPath: DEFINER_SP,
      executeRoles: ["app_web"],
    },
    {
      schema: "app",
      name: "system_entry_proven",
      argTypes: [],
      owner: "audit_writer",
      securityDefiner: true,
      searchPath: DEFINER_SP,
      executeRoles: ["app_worker", "audit_writer"],
    },
    {
      schema: "app",
      name: "issue_system_audit",
      argTypes: ["uuid", "text", "text"],
      owner: "audit_writer",
      securityDefiner: true,
      searchPath: DEFINER_SP,
      executeRoles: ["app_worker"],
    },
    {
      schema: "app",
      name: "attach_system_audit",
      argTypes: ["uuid", "text", "uuid", "text"],
      owner: "audit_writer",
      securityDefiner: true,
      searchPath: DEFINER_SP,
      executeRoles: ["app_worker"],
    },
    {
      schema: "app",
      name: "prune_delivery_queue",
      argTypes: ["integer"],
      owner: "retention_owner",
      securityDefiner: true,
      searchPath: DEFINER_SP,
      executeRoles: ["app_worker"],
    },
  ])
  .policies([
    {
      table: "proposals",
      name: "proposals_web_scope_ceiling",
      permissive: false,
      command: "SELECT",
      roles: ["app_web"],
      using:
        "(app.web_scope_proven() AND (pg_catalog.current_setting('app.scope_kind', true) = 'tenant'))",
    },
    {
      table: "proposals",
      name: "proposals_web_select",
      permissive: true,
      command: "SELECT",
      roles: ["app_web"],
      using: "(tenant_id = (pg_catalog.current_setting('app.tenant_id', true))::uuid)",
    },
    {
      table: "proposal_lines",
      name: "proposal_lines_web_scope_ceiling",
      permissive: false,
      command: "SELECT",
      roles: ["app_web"],
      using:
        "(app.web_scope_proven() AND (pg_catalog.current_setting('app.scope_kind', true) = 'tenant'))",
    },
    {
      table: "proposal_lines",
      name: "proposal_lines_web_select",
      permissive: true,
      command: "SELECT",
      roles: ["app_web"],
      using: "(tenant_id = (pg_catalog.current_setting('app.tenant_id', true))::uuid)",
    },
    {
      table: "delivery_queue",
      name: "delivery_queue_worker_scope_ceiling",
      permissive: false,
      command: "ALL",
      roles: ["app_worker"],
      using: "(pg_catalog.current_setting('app.scope_kind', true) = 'worker')",
      withCheck: "(pg_catalog.current_setting('app.scope_kind', true) = 'worker')",
    },
    {
      table: "delivery_queue",
      name: "delivery_queue_worker_select",
      permissive: true,
      command: "SELECT",
      roles: ["app_worker"],
      using: "true",
    },
    {
      table: "delivery_queue",
      name: "delivery_queue_worker_update",
      permissive: true,
      command: "UPDATE",
      roles: ["app_worker"],
      using: "true",
      withCheck: "true",
    },
    {
      table: "delivery_queue",
      name: "delivery_queue_retention_all",
      permissive: true,
      command: "ALL",
      roles: ["retention_owner"],
      using: "true",
      withCheck: "true",
    },
    {
      table: "_scope_secret",
      name: "_scope_secret_owner_all",
      permissive: true,
      command: "ALL",
      roles: ["invariant_owner"],
      using: "true",
      withCheck: "true",
    },
    {
      table: "_system_audit_secret",
      name: "_system_audit_secret_owner_all",
      permissive: true,
      command: "ALL",
      roles: ["audit_writer"],
      using: "true",
      withCheck: "true",
    },
  ]);

const EXT_MIGRATION_SQL = `
CREATE TABLE app.proposals (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL DEFAULT uuidv7(),
  account_id uuid NOT NULL,
  title text NOT NULL,
  amount_minor bigint NOT NULL,
  meta jsonb NOT NULL DEFAULT '{}'::jsonb,
  secret_note text,
  secret_meta jsonb,
  internal_note text,
  internal_cost bigint,
  created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  PRIMARY KEY (tenant_id, id)
);
ALTER TABLE app.proposals OWNER TO migrator;

CREATE TABLE app.proposal_lines (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL DEFAULT uuidv7(),
  proposal_id uuid NOT NULL,
  label text NOT NULL,
  position integer NOT NULL,
  PRIMARY KEY (tenant_id, id),
  CONSTRAINT proposal_lines_proposal_fk
    FOREIGN KEY (tenant_id, proposal_id) REFERENCES app.proposals (tenant_id, id) ON DELETE CASCADE
);
ALTER TABLE app.proposal_lines OWNER TO migrator;

CREATE TABLE app.delivery_queue (
  id uuid PRIMARY KEY DEFAULT uuidv7(),
  status text NOT NULL DEFAULT 'pending',
  attempts integer NOT NULL DEFAULT 0,
  available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  delivered_at timestamptz,
  updated_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  CONSTRAINT delivery_queue_status_check
    CHECK (status IN ('pending', 'processing', 'delivered', 'failed'))
);
ALTER TABLE app.delivery_queue OWNER TO migrator;

CREATE OR REPLACE FUNCTION app.prune_delivery_queue(p_retention_days integer)
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, app, pg_temp
AS $$
DECLARE
  v_deleted bigint;
BEGIN
  DELETE FROM app.delivery_queue
   WHERE status = 'delivered'
     AND created_at < pg_catalog.now() - pg_catalog.make_interval(days => p_retention_days);
  GET DIAGNOSTICS v_deleted = ROW_COUNT;
  RETURN v_deleted;
END;
$$;
ALTER FUNCTION app.prune_delivery_queue(integer) OWNER TO retention_owner;
REVOKE ALL ON FUNCTION app.prune_delivery_queue(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.prune_delivery_queue(integer) TO app_worker;

-- Tenant entry stub for live read tests (matches kernel contract).
CREATE OR REPLACE FUNCTION app.enter_tenant_user(
  p_tenant_id uuid,
  p_user_id uuid,
  p_required_roles text[]
)
RETURNS TABLE(now_utc text, actor_role text)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, app, pg_temp
AS $$
BEGIN
  PERFORM pg_catalog.set_config('app.scope_kind', 'tenant', true);
  PERFORM pg_catalog.set_config('app.tenant_id', p_tenant_id::text, true);
  PERFORM pg_catalog.set_config('app.user_id', p_user_id::text, true);
  PERFORM pg_catalog.set_config('app.actor_role', 'owner', true);
  PERFORM pg_catalog.set_config('app.web_scope_proof', app._web_scope_mac(), true);
  RETURN QUERY SELECT app.canonical_instant(pg_catalog.transaction_timestamp()), 'owner'::text;
END;
$$;
ALTER FUNCTION app.enter_tenant_user(uuid, uuid, text[]) OWNER TO invariant_owner;
REVOKE ALL ON FUNCTION app.enter_tenant_user(uuid, uuid, text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.enter_tenant_user(uuid, uuid, text[]) TO app_web;
`;

describe("Slice 2 — Pure golden SQL, codecs, sensitivity, and fail-closed AST", () => {
  const tenantScope = asTenant(TENANT_ID, USER_ID);
  const ownerScope = asTenant(TENANT_ID, USER_ID).requireRole("owner");

  it("compiles like, ilike, case, jsonGet, jsonText, jsonContains, min, max with casts & redaction", () => {
    const proj = defineProjection(extGraph, {
      name: "ext.golden_exprs",
      from: "proposals",
      alias: "p",
      cardinality: "many",
      scopes: ["tenant"],
      limit: 10,
      where: ({ cols }) =>
        expr.and(
          expr.like(cols.title, "Alpha%"),
          expr.ilike(cols.secret_note, "%classified%"),
          expr.jsonContains(cols.meta, { tier: "enterprise" }),
          expr.jsonContains(cols.secret_meta, { token: "xyz" }),
        ),
      select: ({ cols }) => ({
        id: cols.id,
        tier: expr.case(
          [
            { when: expr.gte(cols.amount_minor, 1000n), value: "high" },
            { when: expr.gte(cols.amount_minor, 100n), value: "mid" },
          ],
          "low",
          codecs.text,
        ),
        optionalFlag: expr.case(
          [{ when: expr.eq(cols.title, "Special"), value: true }],
          null,
          codecs.boolean,
        ),
        rawTag: expr.jsonGet(cols.meta, "tags"),
        firstTag: expr.jsonText(expr.jsonGet(cols.meta, "tags"), 0),
        region: expr.jsonText(cols.meta, "region"),
        secretTag: expr.jsonText(cols.secret_meta, "code"),
      }),
    });

    const plan = proj.compile(ownerScope, {});
    expect(plan.strategy).toBe("lateral");
    if (plan.strategy !== "lateral") return;

    expect(plan.query.sql).toBe(
      [
        "/* pgcanon:op=ext.golden_exprs */",
        "SELECT",
        '  p.id::text AS "id",',
        `  (CASE WHEN (p.amount_minor >= $7::bigint) THEN $8::text WHEN (p.amount_minor >= $9::bigint) THEN $10::text ELSE $11::text END) AS "tier",`,
        `  (CASE WHEN (p.title = $12::text) THEN $13::boolean ELSE NULL::boolean END)::text AS "optionalFlag",`,
        '  (p.meta -> $14::text)::text AS "rawTag",',
        '  ((p.meta -> $15::text) ->> $16::int) AS "firstTag",',
        '  (p.meta ->> $17::text) AS "region",',
        `  (CASE WHEN (SELECT app.actor_role()) = ANY(ARRAY['owner', 'member']::text[]) THEN p.secret_meta ELSE NULL END ->> $18::text) AS "secretTag"`,
        "FROM app.proposals p",
        "WHERE ((p.tenant_id = $1::uuid) AND (p.title LIKE $2::text) AND (p.secret_note ILIKE $3::text) AND (p.meta @> $4::jsonb) AND (p.secret_meta @> $5::jsonb))",
        "LIMIT $6::int",
      ].join("\n"),
    );
    expect(plan.query.params).toEqual([
      TENANT_ID,
      "Alpha%",
      "%classified%",
      '{"tier":"enterprise"}',
      '{"token":"xyz"}',
      10,
      "1000",
      "high",
      "100",
      "mid",
      "low",
      "Special",
      true,
      "tags",
      "tags",
      0,
      "region",
      "code",
    ]);
    // Both secret_note ILIKE pattern and secret_meta @> payload are redacted!
    expect(plan.query.redactedParams[1]).toBe("Alpha%");
    expect(plan.query.redactedParams[2]).toBe("[REDACTED]");
    expect(plan.query.redactedParams[3]).toBe('{"tier":"enterprise"}');
    expect(plan.query.redactedParams[4]).toBe("[REDACTED]");

    const typeCheckProj = defineProjection(extGraph, {
      name: "ext.type_inference",
      from: "proposals",
      alias: "p",
      cardinality: "many",
      scopes: ["tenant"],
      limit: 5,
      select: ({ cols }) => ({
        likeNonNull: expr.like(cols.title, "Alpha%"),
        ilikeNonNull: expr.ilike(cols.title, "alpha%"),
        likeNullable: expr.like(cols.secret_note, "%x%"),
        ilikeNullable: expr.ilike(cols.secret_note, "%x%"),
        likeNullablePat: expr.like(cols.title, cols.secret_note),
        jsonContainsNonNull: expr.jsonContains(cols.meta, { tier: "enterprise" }),
        jsonContainsNullableTarget: expr.jsonContains(expr.jsonGet(cols.meta, "nested"), { a: 1 }),
        jsonContainsNullableCol: expr.jsonContains(cols.secret_meta, { a: 1 }),
        eqFlag: expr.eq(cols.title, "Alpha"),
        isNullFlag: expr.isNull(cols.secret_note),
        existsFlag: expr.exists({
          table: extGraph.tables.proposal_lines,
          alias: "pl_t",
          where: (lc) => expr.eq(lc.label, "vip"),
        }),
        caseText: expr.case([{ when: expr.eq(cols.title, "A"), value: "a" }], "b", codecs.text),
        caseOptBool: expr.case(
          [{ when: expr.eq(cols.title, "A"), value: true }],
          null,
          codecs.boolean,
        ),
        jsonTextVal: expr.jsonText(cols.meta, "region"),
        minAmount: expr.min(cols.amount_minor),
        maxAmount: expr.max(cols.amount_minor),
        collatedTitle: expr.collateC(cols.title),
        collatedNote: expr.collateC(cols.secret_note),
      }),
    });
    type TypeCheckRow = ReturnType<typeof typeCheckProj.fromWire>[number];
    expectTypeOf<TypeCheckRow["likeNonNull"]>().toEqualTypeOf<boolean>();
    expectTypeOf<TypeCheckRow["ilikeNonNull"]>().toEqualTypeOf<boolean>();
    expectTypeOf<TypeCheckRow["likeNullable"]>().toEqualTypeOf<boolean | null>();
    expectTypeOf<TypeCheckRow["ilikeNullable"]>().toEqualTypeOf<boolean | null>();
    expectTypeOf<TypeCheckRow["likeNullablePat"]>().toEqualTypeOf<boolean | null>();
    expectTypeOf<TypeCheckRow["jsonContainsNonNull"]>().toEqualTypeOf<boolean>();
    expectTypeOf<TypeCheckRow["jsonContainsNullableTarget"]>().toEqualTypeOf<boolean | null>();
    expectTypeOf<TypeCheckRow["jsonContainsNullableCol"]>().toEqualTypeOf<boolean | null>();
    expectTypeOf<TypeCheckRow["eqFlag"]>().toEqualTypeOf<boolean>();
    expectTypeOf<TypeCheckRow["isNullFlag"]>().toEqualTypeOf<boolean>();
    expectTypeOf<TypeCheckRow["existsFlag"]>().toEqualTypeOf<boolean>();
    expectTypeOf<TypeCheckRow["caseText"]>().toEqualTypeOf<string>();
    expectTypeOf<TypeCheckRow["caseOptBool"]>().toEqualTypeOf<boolean | null>();
    expectTypeOf<TypeCheckRow["jsonTextVal"]>().toEqualTypeOf<string | null>();
    expectTypeOf<TypeCheckRow["minAmount"]>().toEqualTypeOf<bigint | null>();
    expectTypeOf<TypeCheckRow["maxAmount"]>().toEqualTypeOf<bigint | null>();
    expectTypeOf<TypeCheckRow["collatedTitle"]>().toEqualTypeOf<string>();
    expectTypeOf<TypeCheckRow["collatedNote"]>().toEqualTypeOf<string | null>();

    // fromWire rejects null or non-object rows inside cardinality: "many" arrays (top-level & nested).
    expectInvariantCode(() => typeCheckProj.fromWire([null]), "PGCANON_WIRE_NULL_ROW");
    expectInvariantCode(() => typeCheckProj.fromWire(["bad"]), "PGCANON_WIRE_NULL_ROW");
    const nestedManyProj = defineProjection(extGraph, {
      name: "ext.nested_wire_null_row",
      from: "proposals",
      alias: "p",
      cardinality: "one",
      scopes: ["tenant"],
      select: ({ cols, many }) => ({
        id: cols.id,
        lines: many("lines", {
          table: extGraph.tables.proposal_lines,
          alias: "pl",
          select: ({ cols: lc }) => ({ id: lc.id }),
        }),
      }),
    });
    expectInvariantCode(
      () => nestedManyProj.fromWire({ id: PROP_1, lines: [null] }),
      "PGCANON_WIRE_NULL_ROW",
    );

    // Nullability inference on expr.case, expr.jsonGet, expr.jsonText, expr.min, expr.max
    const cols = {
      amount: {
        kind: "col" as const,
        tableAlias: "p",
        tableName: "proposals",
        columnName: "amount_minor",
        codec: codecs.bigint,
        nullable: false,
      },
      note: {
        kind: "col" as const,
        tableAlias: "p",
        tableName: "proposals",
        columnName: "secret_note",
        codec: codecs.text,
        nullable: true,
      },
      meta: {
        kind: "col" as const,
        tableAlias: "p",
        tableName: "proposals",
        columnName: "meta",
        codec: codecs.jsonb,
        nullable: false,
      },
    };
    expect(
      expr.case([{ when: expr.gt(cols.amount, 0n), value: "pos" }], "zero", codecs.text).nullable,
    ).toBe(false);
    expect(
      expr.case([{ when: expr.gt(cols.amount, 0n), value: "pos" }], null, codecs.text).nullable,
    ).toBe(true);
    expect(
      expr.case([{ when: expr.gt(cols.amount, 0n), value: cols.note }], "fallback", codecs.text)
        .nullable,
    ).toBe(true);
    expect(expr.jsonGet(cols.meta, "a").nullable).toBe(true);
    expect(expr.jsonText(cols.meta, 0).nullable).toBe(true);
    expect(expr.jsonContains(cols.meta, null).value).toBe("null");
    expect(expr.min(cols.amount).nullable).toBe(true);
    expect(expr.min(cols.amount).codec).toBe(codecs.bigint);
    expect(expr.max(cols.amount).nullable).toBe(true);
    expect(expr.max(cols.amount).codec).toBe(codecs.bigint);
  });

  it("propagates sensitivity through expr.case, expr.jsonText, and expr.jsonContains", () => {
    const proj = defineProjection(extGraph, {
      name: "ext.sensitivity",
      from: "proposals",
      alias: "p",
      cardinality: "many",
      scopes: ["tenant"],
      limit: 5,
      where: ({ cols }) =>
        expr.and(
          expr.eq(
            expr.case(
              [{ when: expr.eq(cols.title, "a"), value: cols.secret_note }],
              "b",
              codecs.text,
            ),
            "target-secret",
          ),
          expr.eq(expr.jsonText(cols.secret_meta, "key"), "meta-secret"),
        ),
      select: ({ cols }) => ({ id: cols.id }),
    });
    const plan = proj.compile(ownerScope, {});
    expect(plan.strategy).toBe("lateral");
    if (plan.strategy === "lateral") {
      expect(plan.query.params).toContain("target-secret");
      expect(plan.query.params).toContain("meta-secret");
      expect(plan.query.redactedParams).not.toContain("target-secret");
      expect(plan.query.redactedParams).not.toContain("meta-secret");
      expect(
        plan.query.redactedParams.filter((v) => v === "[REDACTED]").length,
      ).toBeGreaterThanOrEqual(2);
    }
  });

  it("validates operand types, empty branches, undefined params, and unregistered codecs", () => {
    const numCol = {
      kind: "col" as const,
      tableAlias: "p",
      tableName: "proposals",
      columnName: "amount_minor",
      codec: codecs.bigint,
      nullable: false,
    };
    const textCol = {
      kind: "col" as const,
      tableAlias: "p",
      tableName: "proposals",
      columnName: "title",
      codec: codecs.text,
      nullable: false,
    };
    const jsonCol = {
      kind: "col" as const,
      tableAlias: "p",
      tableName: "proposals",
      columnName: "meta",
      codec: codecs.jsonb,
      nullable: false,
    };

    expectInvariantCode(() => expr.like(numCol, "%1%"), "PGCANON_PATTERN_NON_TEXT");
    expectInvariantCode(() => expr.ilike(numCol, "%1%"), "PGCANON_PATTERN_NON_TEXT");
    expectInvariantCode(() => expr.like(textCol, numCol), "PGCANON_PATTERN_NON_TEXT");
    expectInvariantCode(
      () => expr.like(textCol, undefined as unknown as string),
      "PGCANON_UNDEFINED_PARAM",
    );
    expectInvariantCode(() => expr.case([], "fallback", codecs.text), "PGCANON_EMPTY_CASE");
    expectInvariantCode(
      () =>
        expr.case([{ when: expr.eq(textCol, "a"), value: "b" }], "c", { pgType: "text" } as never),
      "PGCANON_INVALID_CODEC",
    );
    expectInvariantCode(
      () => expr.case([{ when: expr.eq(textCol, "a"), value: "b" }], undefined, codecs.text),
      "PGCANON_UNDEFINED_PARAM",
    );
    expectInvariantCode(() => expr.jsonGet(textCol, "k"), "PGCANON_JSON_NON_JSONB");
    expectInvariantCode(() => expr.jsonText(textCol, "k"), "PGCANON_JSON_NON_JSONB");
    expectInvariantCode(() => expr.jsonContains(textCol, { a: 1 }), "PGCANON_JSON_NON_JSONB");
    expectInvariantCode(() => expr.jsonGet(jsonCol, 1.5), "PGCANON_INVALID_JSON_KEY");
    expectInvariantCode(
      () => expr.jsonText(jsonCol, undefined as unknown as string),
      "PGCANON_UNDEFINED_PARAM",
    );
    expectInvariantCode(() => expr.jsonContains(jsonCol, undefined), "PGCANON_UNDEFINED_PARAM");
    expectInvariantCode(() => expr.jsonContains(jsonCol, () => {}), "PGCANON_INVALID_JSON_VALUE");
    expectInvariantCode(
      () => expr.min({ ...textCol, codec: { pgType: "text" } } as never),
      "PGCANON_INVALID_CODEC",
    );
    expectInvariantCode(
      () => expr.max({ ...textCol, codec: { pgType: "text" } } as never),
      "PGCANON_INVALID_CODEC",
    );
  });

  it("compiles distinctOn (root CTE and plain), groupBy + having, and enforces structural guards", () => {
    // 1. DISTINCT ON inside root CTE when `many` lateral branches exist
    const distinctCteProj = defineProjection(extGraph, {
      name: "ext.distinct_on_cte",
      from: "proposals",
      alias: "p",
      cardinality: "many",
      scopes: ["tenant"],
      limit: 5,
      distinctOn: ({ cols }) => [cols.account_id],
      orderBy: ({ cols }) => [expr.asc(cols.account_id), expr.desc(cols.created_at)],
      select: ({ cols, many }) => ({
        accountId: cols.account_id,
        id: cols.id,
        lines: many("lines", {
          table: extGraph.tables.proposal_lines,
          alias: "pl",
          orderBy: ({ cols: lc }) => [expr.asc(lc.position)],
          select: ({ cols: lc }) => ({ id: lc.id, label: lc.label }),
        }),
      }),
    });
    const ctePlan = distinctCteProj.compile(tenantScope, {});
    expect(ctePlan.strategy).toBe("lateral");
    if (ctePlan.strategy === "lateral") {
      expect(ctePlan.query.sql).toContain("SELECT DISTINCT ON (p.account_id) p.tenant_id, p.id");
      // Outer SELECT must NOT repeat DISTINCT ON after the CTE already deduplicated.
      expect(ctePlan.query.sql.split("DISTINCT ON").length - 1).toBe(1);
    }

    // Batched mode also supports DISTINCT ON on the root query.
    const batchedDistinct = distinctCteProj.compile(tenantScope, {}, { strategy: "batched" });
    expect(batchedDistinct.strategy).toBe("batched");
    if (batchedDistinct.strategy === "batched") {
      expect(batchedDistinct.rootQuery.sql).toContain("SELECT DISTINCT ON (p.account_id)");
    }

    // 2. DISTINCT ON without orderBy fails closed.
    const badDistinct = defineProjection(extGraph, {
      name: "ext.bad_distinct",
      from: "proposals",
      alias: "p",
      cardinality: "many",
      scopes: ["tenant"],
      limit: 5,
      distinctOn: ({ cols }) => [cols.account_id],
      select: ({ cols }) => ({ id: cols.id }),
    });
    expectInvariantCode(() => badDistinct.compile(tenantScope, {}), "PGCANON_DISTINCT_ON_ORDER_BY");

    // 3. GROUP BY + HAVING golden SQL
    const groupProj = defineProjection(extGraph, {
      name: "ext.grouped",
      from: "proposals",
      alias: "p",
      cardinality: "many",
      scopes: ["tenant"],
      limit: 20,
      groupBy: ({ cols }) => [cols.account_id],
      having: ({ cols }) => expr.gte(expr.sum(cols.amount_minor), "100"),
      orderBy: ({ cols }) => [expr.asc(cols.account_id)],
      select: ({ cols }) => ({
        accountId: cols.account_id,
        rowCount: expr.count({ as: "number" }),
        totalMinor: expr.sum(cols.amount_minor),
        minMinor: expr.min(cols.amount_minor),
        maxMinor: expr.max(cols.amount_minor),
      }),
    });
    const groupPlan = groupProj.compile(tenantScope, {});
    expect(groupPlan.strategy).toBe("lateral");
    if (groupPlan.strategy === "lateral") {
      expect(groupPlan.query.sql).toBe(
        [
          "/* pgcanon:op=ext.grouped */",
          "SELECT",
          '  p.account_id::text AS "accountId",',
          '  (pg_catalog.count(*))::text AS "rowCount",',
          '  pg_catalog.sum(p.amount_minor)::text AS "totalMinor",',
          '  pg_catalog.min(p.amount_minor)::text AS "minMinor",',
          '  pg_catalog.max(p.amount_minor)::text AS "maxMinor"',
          "FROM app.proposals p",
          "WHERE (p.tenant_id = $1::uuid)",
          "GROUP BY p.account_id",
          "HAVING (pg_catalog.sum(p.amount_minor) >= $2::numeric)",
          "ORDER BY p.account_id ASC",
          "LIMIT $3::int",
        ].join("\n"),
      );
      expect(groupPlan.query.params).toEqual([TENANT_ID, "100", 20]);
    }

    // 4. GROUP BY rejected in batched mode
    expectInvariantCode(
      () => groupProj.compile(tenantScope, {}, { strategy: "batched" }),
      "PGCANON_GROUP_BY_UNSUPPORTED_FEATURE",
    );

    // 5. HAVING without GROUP BY fails closed
    const badHaving = defineProjection(extGraph, {
      name: "ext.bad_having",
      from: "proposals",
      alias: "p",
      cardinality: "many",
      scopes: ["tenant"],
      limit: 5,
      having: () => expr.gt(expr.count(), 1n),
      select: ({ cols }) => ({ accountId: cols.account_id }),
    });
    expectInvariantCode(
      () => badHaving.compile(tenantScope, {}),
      "PGCANON_HAVING_WITHOUT_GROUP_BY",
    );

    const badEmptyGroupHaving = defineProjection(extGraph, {
      name: "ext.bad_empty_group_having",
      from: "proposals",
      alias: "p",
      cardinality: "many",
      scopes: ["tenant"],
      limit: 5,
      groupBy: () => [],
      having: () => expr.gt(expr.count(), 1n),
      select: ({ cols }) => ({ accountId: cols.account_id }),
    });
    expectInvariantCode(
      () => badEmptyGroupHaving.compile(tenantScope, {}),
      "PGCANON_HAVING_WITHOUT_GROUP_BY",
    );

    // 6. GROUP BY combined with `many` or nested relation inside `group(...)` fails closed
    const badGroupMany = defineProjection(extGraph, {
      name: "ext.bad_group_many",
      from: "proposals",
      alias: "p",
      cardinality: "many",
      scopes: ["tenant"],
      limit: 5,
      groupBy: ({ cols }) => [cols.account_id],
      select: ({ cols, many }) => ({
        accountId: cols.account_id,
        lines: many("lines", {
          table: extGraph.tables.proposal_lines,
          alias: "pl",
          select: ({ cols: lc }) => ({ id: lc.id }),
        }),
      }),
    });
    expectInvariantCode(
      () => badGroupMany.compile(tenantScope, {}),
      "PGCANON_GROUP_BY_UNSUPPORTED_FEATURE",
    );
  });

  it("blocks unauthorized visibleTo columns in CASE, ILIKE, GROUP BY, HAVING, DISTINCT ON, JSONB, and min/max", () => {
    const shareScope = asShareToken("tok-share");
    const viewerScope = asTenant(TENANT_ID, USER_ID).requireRole("viewer");

    const probes: readonly { readonly name: string; readonly run: () => unknown }[] = [
      {
        name: "CASE WHEN in SELECT without requireRole",
        run: () =>
          defineProjection(extGraph, {
            name: "sec.case_when",
            from: "proposals",
            alias: "p",
            cardinality: "many",
            scopes: ["tenant"],
            limit: 5,
            select: ({ cols }) => ({
              flag: expr.case(
                [{ when: expr.isNotNull(cols.internal_note), value: true }],
                false,
                codecs.boolean,
              ),
            }),
          }).compile(tenantScope, {}),
      },
      {
        name: "CASE THEN in SELECT under share scope",
        run: () =>
          defineProjection(extGraph, {
            name: "sec.case_then_share",
            from: "proposals",
            alias: "p",
            cardinality: "many",
            scopes: ["share"],
            limit: 5,
            select: ({ cols }) => ({
              leaked: expr.case(
                // biome-ignore lint/suspicious/noExplicitAny: adversarial bypass probe
                [{ when: expr.eq(cols.title, "x"), value: (cols as any).internal_note }],
                "none",
                codecs.text,
              ),
            }),
          }).compile(shareScope, {}),
      },
      {
        name: "ILIKE on visibleTo column in WHERE",
        run: () =>
          defineProjection(extGraph, {
            name: "sec.ilike_where",
            from: "proposals",
            alias: "p",
            cardinality: "many",
            scopes: ["tenant"],
            limit: 5,
            where: ({ cols }) => expr.ilike(cols.internal_note, "%secret%"),
            select: ({ cols }) => ({ id: cols.id }),
          }).compile(viewerScope, {}),
      },
      {
        name: "ILIKE on visibleTo column even in SELECT",
        run: () =>
          defineProjection(extGraph, {
            name: "sec.ilike_select",
            from: "proposals",
            alias: "p",
            cardinality: "many",
            scopes: ["tenant"],
            limit: 5,
            select: ({ cols }) => ({ matches: expr.ilike(cols.internal_note, "%secret%") }),
          }).compile(tenantScope, {}),
      },
      {
        name: "GROUP BY visibleTo column",
        run: () =>
          defineProjection(extGraph, {
            name: "sec.group_by",
            from: "proposals",
            alias: "p",
            cardinality: "many",
            scopes: ["tenant"],
            limit: 5,
            groupBy: ({ cols }) => [cols.internal_note],
            select: ({ cols }) => ({ id: cols.account_id }),
          }).compile(tenantScope, {}),
      },
      {
        name: "HAVING visibleTo column",
        run: () =>
          defineProjection(extGraph, {
            name: "sec.having",
            from: "proposals",
            alias: "p",
            cardinality: "many",
            scopes: ["tenant"],
            limit: 5,
            groupBy: ({ cols }) => [cols.account_id],
            having: ({ cols }) => expr.gt(expr.min(cols.internal_cost), 0n),
            select: ({ cols }) => ({ accountId: cols.account_id }),
          }).compile(tenantScope, {}),
      },
      {
        name: "DISTINCT ON visibleTo column",
        run: () =>
          defineProjection(extGraph, {
            name: "sec.distinct_on",
            from: "proposals",
            alias: "p",
            cardinality: "many",
            scopes: ["tenant"],
            limit: 5,
            distinctOn: ({ cols }) => [cols.internal_note],
            orderBy: ({ cols }) => [expr.asc(cols.internal_note)],
            select: ({ cols }) => ({ id: cols.id }),
          }).compile(tenantScope, {}),
      },
      {
        name: "JSONB @> on visibleTo column",
        run: () =>
          defineProjection(extGraph, {
            name: "sec.json_contains",
            from: "proposals",
            alias: "p",
            cardinality: "many",
            scopes: ["tenant"],
            limit: 5,
            where: ({ cols }) => expr.jsonContains(cols.secret_meta, { flag: true }),
            select: ({ cols }) => ({ id: cols.id }),
          }).compile(viewerScope, {}),
      },
      {
        name: "JSONB ->> on visibleTo column in WHERE",
        run: () =>
          defineProjection(extGraph, {
            name: "sec.json_text_where",
            from: "proposals",
            alias: "p",
            cardinality: "many",
            scopes: ["tenant"],
            limit: 5,
            where: ({ cols }) => expr.eq(expr.jsonText(cols.secret_meta, "code"), "abc"),
            select: ({ cols }) => ({ id: cols.id }),
          }).compile(tenantScope, {}),
      },
      {
        name: "JSONB -> on visibleTo column under share scope",
        run: () =>
          defineProjection(extGraph, {
            name: "sec.json_get_share",
            from: "proposals",
            alias: "p",
            cardinality: "many",
            scopes: ["share"],
            limit: 5,
            select: ({ cols }) => ({
              // biome-ignore lint/suspicious/noExplicitAny: adversarial bypass probe
              leaked: expr.jsonGet((cols as any).secret_meta, "code"),
            }),
          }).compile(shareScope, {}),
      },
      {
        name: "min/max on visibleTo column without requireRole",
        run: () =>
          defineProjection(extGraph, {
            name: "sec.max_visible",
            from: "proposals",
            alias: "p",
            cardinality: "one",
            scopes: ["tenant"],
            select: ({ cols }) => ({ maxCost: expr.max(cols.internal_cost) }),
          }).compile(tenantScope, {}),
      },
    ];

    for (const probe of probes) {
      expectInvariantCode(probe.run, "PGCANON_VISIBLE_TO_FORBIDDEN");
    }
  });

  it("weaves scope predicates into nested EXISTS inside CASE, ILIKE, DISTINCT ON, GROUP BY, and HAVING", () => {
    const existsSub = () =>
      expr.exists({
        table: extGraph.tables.proposal_lines,
        alias: "pl_sub",
        where: (lc) => expr.eq(lc.label, "vip"),
      });

    const proj = defineProjection(extGraph, {
      name: "sec.weave_all",
      from: "proposals",
      alias: "p",
      cardinality: "many",
      scopes: ["tenant"],
      limit: 5,
      distinctOn: () => [existsSub()],
      groupBy: ({ cols }) => [cols.account_id, existsSub()],
      having: () => expr.and(existsSub(), expr.gte(expr.count(), 1n)),
      orderBy: () => [expr.desc(existsSub())],
      select: ({ cols }) => ({
        accountId: cols.account_id,
        hasVip: expr.case([{ when: existsSub(), value: true }], false, codecs.boolean),
      }),
    });

    const plan = proj.compile(tenantScope, {});
    expect(plan.strategy).toBe("lateral");
    if (plan.strategy !== "lateral") return;

    // DISTINCT ON, GROUP BY, HAVING, ORDER BY, and CASE WHEN all received the tenant scope predicate on pl_sub.
    const matches = plan.query.sql.match(
      /EXISTS \(SELECT 1 FROM app\.proposal_lines pl_sub WHERE \(pl_sub\.tenant_id = \$\d+::uuid\)/g,
    );
    expect(matches?.length).toBeGreaterThanOrEqual(5);
  });
});

describe("Slice 2 — Live PostgreSQL 18.7 execution & queue timestamp proofs", () => {
  let template: TemplateDatabaseHandle;
  let clone: ClonedDatabaseHandle;
  let admin: PgDriver;
  let web: PgDriver;
  let worker: PgDriver;

  beforeAll(async () => {
    const cfg = inject("pgTestConfig");
    template = await prepareTemplateDatabase({
      adminUrl: cfg.adminUrl,
      templateName: `pgc_slice2_tpl_${process.pid}`,
      migratorPassword: "pgcanon_migrator",
      connectRoles: ["migrator", "app_web", "app_worker"],
      migrations: [
        {
          name: "0001_kernel_bootstrap.sql",
          sql: emitKernelBootstrapSql({ includeSystemTables: false }),
          runAs: "admin",
        },
        {
          name: "0002_slice2_schema.sql",
          sql: EXT_MIGRATION_SQL,
          runAs: "admin",
        },
        {
          name: "0003_slice2_guards.sql",
          sql: emitCatalogGuards(extGraph)
            .batches.map((b) => b.sql)
            .join("\n\n"),
          runAs: "admin",
        },
      ],
    });

    clone = await cloneTemplateDatabase(
      {
        adminUrl: cfg.adminUrl,
        templateName: template.templateName,
        connectRoles: ["migrator", "app_web", "app_worker"],
      },
      `pgc_slice2_${process.pid}`,
    );

    admin = createPgDriver({ connectionString: clone.urlFor("postgres"), max: 4 });
    web = createPgDriver({ connectionString: clone.urlFor("app_web", "pgcanon_app_web"), max: 4 });
    worker = createPgDriver({
      connectionString: clone.urlFor("app_worker", "pgcanon_app_worker"),
      max: 4,
    });

    // Seed tenant proposals (plus an isolated other-tenant row) and queue row.
    await admin.query(
      `INSERT INTO app.proposals
         (tenant_id, id, account_id, title, amount_minor, meta, created_at)
       VALUES
         ($1::uuid, $3::uuid, $7::uuid, 'Alpha Launch', 500, '{"tier":"enterprise","tags":["vip","west"],"region":"us"}', '2026-12-01T10:00:00.000000Z'),
         ($1::uuid, $4::uuid, $7::uuid, 'Alpha Renewal', 1500, '{"tier":"enterprise","tags":["core","west"],"region":"eu"}', '2026-12-02T10:00:00.123456Z'),
         ($1::uuid, $5::uuid, $8::uuid, 'Beta Pilot', 200, '{"tier":"starter","tags":["trial"],"region":"apac"}', '2026-12-03T10:00:00.000000Z'),
         ($2::uuid, $6::uuid, $7::uuid, 'Alpha Foreign', 99999, '{"tier":"enterprise","tags":["vip"],"region":"us"}', '2026-12-04T10:00:00.000000Z')`,
      [TENANT_ID, OTHER_TENANT_ID, PROP_1, PROP_2, PROP_3, PROP_4, ACCT_A, ACCT_B],
    );
    await admin.query(
      `INSERT INTO app.proposal_lines (tenant_id, id, proposal_id, label, position)
       VALUES
         ($1::uuid, $2::uuid, $5::uuid, 'alpha-old-line', 1),
         ($1::uuid, $3::uuid, $6::uuid, 'alpha-new-line-1', 1),
         ($1::uuid, $4::uuid, $6::uuid, 'alpha-new-line-2', 2)`,
      [TENANT_ID, LINE_1, LINE_2, LINE_3, PROP_1, PROP_2],
    );
    await admin.query(
      `INSERT INTO app.delivery_queue (id, status, attempts, available_at, delivered_at, updated_at)
       VALUES ($1::uuid, 'pending', 0, pg_catalog.now() - interval '5 seconds', NULL, '2020-01-01T00:00:00Z')`,
      [QUEUE_1],
    );
  });

  afterAll(async () => {
    await Promise.allSettled([worker?.close(), web?.close(), admin?.close()]);
    if (clone !== undefined) await clone.drop().catch(() => {});
    if (template !== undefined) await template.drop().catch(() => {});
  });

  it("executes CASE, ILIKE, JSONB -> / ->> / @>, DISTINCT ON (with lateral CTE), and GROUP BY + HAVING + count/sum/min/max on PG 18.7", async () => {
    const scope = asTenant(TENANT_ID, USER_ID).requireRole("owner");

    // 1. CASE + ILIKE + JSONB -> / ->> (string & int index) + @>
    const exprProj = defineProjection(extGraph, {
      name: "live.expr_ops",
      from: "proposals",
      alias: "p",
      cardinality: "many",
      scopes: ["tenant"],
      limit: 10,
      where: ({ cols }) =>
        expr.and(
          expr.ilike(cols.title, "alpha%"),
          expr.jsonContains(cols.meta, { tier: "enterprise" }),
        ),
      orderBy: ({ cols }) => [expr.asc(cols.created_at)],
      select: ({ cols }) => ({
        id: cols.id,
        tier: expr.case(
          [
            { when: expr.gte(cols.amount_minor, 1000n), value: "large" },
            { when: expr.gte(cols.amount_minor, 400n), value: "medium" },
          ],
          "small",
          codecs.text,
        ),
        tagsJson: expr.jsonGet(cols.meta, "tags"),
        firstTag: expr.jsonText(expr.jsonGet(cols.meta, "tags"), 0),
        region: expr.jsonText(cols.meta, "region"),
      }),
    });

    const exprRes = await run(web, exprProj, scope, {});
    expect(exprRes.status).toBe("ok");
    if (exprRes.status === "ok") {
      expect(exprRes.value).toEqual([
        {
          id: PROP_1,
          tier: "medium",
          tagsJson: ["vip", "west"],
          firstTag: "vip",
          region: "us",
        },
        {
          id: PROP_2,
          tier: "large",
          tagsJson: ["core", "west"],
          firstTag: "core",
          region: "eu",
        },
      ]);
    }

    // 2. DISTINCT ON inside root CTE with `many` lateral branch + LIMIT
    const distinctProj = defineProjection(extGraph, {
      name: "live.distinct_on_latest_per_account",
      from: "proposals",
      alias: "p",
      cardinality: "many",
      scopes: ["tenant"],
      limit: 10,
      distinctOn: ({ cols }) => [cols.account_id],
      orderBy: ({ cols }) => [expr.asc(cols.account_id), expr.desc(cols.created_at)],
      select: ({ cols, many }) => ({
        accountId: cols.account_id,
        id: cols.id,
        title: cols.title,
        lines: many("lines", {
          table: extGraph.tables.proposal_lines,
          alias: "pl",
          orderBy: ({ cols: lc }) => [expr.asc(lc.position)],
          select: ({ cols: lc }) => ({ label: lc.label }),
        }),
      }),
    });
    const distRes = await run(web, distinctProj, scope, {});
    expect(distRes.status).toBe("ok");
    if (distRes.status === "ok") {
      expect(distRes.value).toEqual([
        {
          accountId: ACCT_A,
          id: PROP_2,
          title: "Alpha Renewal",
          lines: [{ label: "alpha-new-line-1" }, { label: "alpha-new-line-2" }],
        },
        {
          accountId: ACCT_B,
          id: PROP_3,
          title: "Beta Pilot",
          lines: [],
        },
      ]);
    }

    // 3. GROUP BY + HAVING + count({ as: "number" }) + sum + min + max
    const groupProj = defineProjection(extGraph, {
      name: "live.account_rollups",
      from: "proposals",
      alias: "p",
      cardinality: "many",
      scopes: ["tenant"],
      limit: 10,
      groupBy: ({ cols }) => [cols.account_id],
      having: () => expr.gte(expr.count({ as: "number" }), 2),
      orderBy: ({ cols }) => [expr.asc(cols.account_id)],
      select: ({ cols }) => ({
        accountId: cols.account_id,
        proposalCount: expr.count({ as: "number" }),
        totalMinor: expr.sum(cols.amount_minor),
        minMinor: expr.min(cols.amount_minor),
        maxMinor: expr.max(cols.amount_minor),
        latestAt: expr.max(cols.created_at),
      }),
    });
    const groupRes = await run(web, groupProj, scope, {});
    expect(groupRes.status).toBe("ok");
    if (groupRes.status === "ok") {
      expect(groupRes.value).toEqual([
        {
          accountId: ACCT_A,
          proposalCount: 2,
          totalMinor: "2000",
          minMinor: 500n,
          maxMinor: 1500n,
          latestAt: "2026-12-02T10:00:00.123456Z",
        },
      ]);
    }
  });

  it("completeQueueItem returns exact DB-stamped canonical PgInstant deliveredAt and updatedAt", async () => {
    const workerScope = asSystem("worker:delivery");

    const claimed = await claimQueueBatch(worker, extGraph, {
      table: "delivery_queue",
      scope: workerScope,
      limit: 1,
      leaseSeconds: 30,
    });
    expect(claimed.items).toHaveLength(1);
    const id = claimed.items[0]?.["id"] as string;
    const attempts = claimed.items[0]?.["attempts"] as number;

    // Retry returns statusAfter, deliveredAt: null, and exact DB updatedAt.
    const retried = await completeQueueItem(worker, extGraph, {
      table: "delivery_queue",
      scope: workerScope,
      key: { id },
      outcome: "retry",
      retryDelaySeconds: 0,
      expectedAttempts: attempts,
    });
    expect(retried.updated).toBe(true);
    expect(retried.statusAfter).toBe("pending");
    expect(retried.deliveredAt).toBeNull();
    expect(retried.updatedAt).toBeDefined();
    expect(assertCanonicalPgInstant(retried.updatedAt ?? "", "updatedAt")).toBe(retried.updatedAt);

    const dbRetry = await admin.query<{
      readonly status: string;
      readonly delivered_at: string | null;
      readonly updated_at: string;
    }>(
      `SELECT status,
              app.canonical_instant(delivered_at) AS delivered_at,
              app.canonical_instant(updated_at) AS updated_at
         FROM app.delivery_queue
        WHERE id = $1::uuid`,
      [id],
    );
    expect(retried.updatedAt).toBe(dbRetry.rows[0]?.updated_at);
    expect(dbRetry.rows[0]?.delivered_at).toBeNull();

    // Re-claim and deliver -> returns exact DB-stamped deliveredAt & updatedAt!
    const reclaimed = await claimQueueBatch(worker, extGraph, {
      table: "delivery_queue",
      scope: workerScope,
      limit: 1,
      leaseSeconds: 30,
    });
    const attempts2 = reclaimed.items[0]?.["attempts"] as number;

    const stale = await completeQueueItem(worker, extGraph, {
      table: "delivery_queue",
      scope: workerScope,
      key: { id },
      outcome: "delivered",
      expectedAttempts: attempts,
    });
    expect(stale.updated).toBe(false);
    expect("statusAfter" in stale).toBe(false);
    expect("deliveredAt" in stale).toBe(false);
    expect("updatedAt" in stale).toBe(false);

    const done = await completeQueueItem(worker, extGraph, {
      table: "delivery_queue",
      scope: workerScope,
      key: { id },
      outcome: "delivered",
      expectedAttempts: attempts2,
    });
    expect(done.updated).toBe(true);
    expect(done.statusAfter).toBe("delivered");
    expect(done.deliveredAt).toBeDefined();
    expect(done.updatedAt).toBeDefined();
    expect(assertCanonicalPgInstant(done.deliveredAt ?? "", "deliveredAt")).toBe(done.deliveredAt);
    expect(assertCanonicalPgInstant(done.updatedAt ?? "", "updatedAt")).toBe(done.updatedAt);

    const dbDone = await admin.query<{
      readonly status: string;
      readonly delivered_at: string;
      readonly updated_at: string;
    }>(
      `SELECT status,
              app.canonical_instant(delivered_at) AS delivered_at,
              app.canonical_instant(updated_at) AS updated_at
         FROM app.delivery_queue
        WHERE id = $1::uuid`,
      [id],
    );
    expect(done.deliveredAt).toBe(dbDone.rows[0]?.delivered_at);
    expect(done.updatedAt).toBe(dbDone.rows[0]?.updated_at);
    expect(done.deliveredAt).toBe(done.updatedAt);
  });

  it("reuses parameterized expression placeholders across DISTINCT ON/ORDER BY and GROUP BY/SELECT/HAVING on PG 18.7", async () => {
    const scope = asTenant(TENANT_ID, USER_ID).requireRole("owner");

    // 1. DISTINCT ON + ORDER BY sharing parameterized expr.jsonText(cols.meta, "region")
    const distinctJsonProj = defineProjection(extGraph, {
      name: "live.distinct_on_json_region",
      from: "proposals",
      alias: "p",
      cardinality: "many",
      scopes: ["tenant"],
      limit: 10,
      distinctOn: ({ cols }) => [expr.jsonText(cols.meta, "region")],
      orderBy: ({ cols }) => [
        expr.asc(expr.jsonText(cols.meta, "region")),
        expr.desc(cols.created_at),
      ],
      select: ({ cols }) => ({
        region: expr.jsonText(cols.meta, "region"),
        title: cols.title,
      }),
    });
    const distinctPlan = distinctJsonProj.compile(scope, {});
    expect(distinctPlan.strategy).toBe("lateral");
    if (distinctPlan.strategy === "lateral") {
      expect(distinctPlan.query.sql).toContain("DISTINCT ON ((p.meta ->> $1::text))");
      expect(distinctPlan.query.sql).toContain("ORDER BY (p.meta ->> $1::text) ASC");
      expect(distinctPlan.query.sql).toContain('(p.meta ->> $1::text) AS "region"');
      expect(distinctPlan.query.params).toEqual(["region", TENANT_ID, 10]);
    }
    const distinctRes = await run(web, distinctJsonProj, scope, {});
    expect(distinctRes.status).toBe("ok");
    if (distinctRes.status === "ok") {
      expect(distinctRes.value).toEqual([
        { region: "apac", title: "Beta Pilot" },
        { region: "eu", title: "Alpha Renewal" },
        { region: "us", title: "Alpha Launch" },
      ]);
    }

    // 2. GROUP BY + SELECT + HAVING sharing parameterized expr.jsonText(cols.meta, "region")
    const groupJsonProj = defineProjection(extGraph, {
      name: "live.group_by_json_region",
      from: "proposals",
      alias: "p",
      cardinality: "many",
      scopes: ["tenant"],
      limit: 10,
      groupBy: ({ cols }) => [expr.jsonText(cols.meta, "region")],
      having: ({ cols }) => expr.neq(expr.jsonText(cols.meta, "region"), "apac"),
      orderBy: ({ cols }) => [expr.asc(expr.jsonText(cols.meta, "region"))],
      select: ({ cols }) => ({
        region: expr.jsonText(cols.meta, "region"),
        cnt: expr.count({ as: "number" }),
      }),
    });
    const groupPlan = groupJsonProj.compile(scope, {});
    expect(groupPlan.strategy).toBe("lateral");
    if (groupPlan.strategy === "lateral") {
      expect(groupPlan.query.sql).toContain("GROUP BY (p.meta ->> $2::text)");
      expect(groupPlan.query.sql).toContain("HAVING ((p.meta ->> $2::text) <> $3::text)");
      expect(groupPlan.query.sql).toContain("ORDER BY (p.meta ->> $2::text) ASC");
      expect(groupPlan.query.sql).toContain('(p.meta ->> $2::text) AS "region"');
      expect(groupPlan.query.params).toEqual([TENANT_ID, "region", "apac", 10]);
    }
    const groupRes = await run(web, groupJsonProj, scope, {});
    expect(groupRes.status).toBe("ok");
    if (groupRes.status === "ok") {
      expect(groupRes.value).toEqual([
        { region: "eu", cnt: 1 },
        { region: "us", cnt: 1 },
      ]);
    }
  });

  it("enforces mandatory expectedAttempts lease fencing on completeQueueItem and maxAttempts cutoff on claimQueueBatch", async () => {
    const workerScope = asSystem("worker:fence-test");
    const poisonId = "01970000-0000-7000-8000-000000000402";
    await admin.query(
      `INSERT INTO app.delivery_queue (id, status, attempts, available_at, delivered_at, updated_at)
       VALUES ($1::uuid, 'pending', 0, pg_catalog.now() - interval '5 seconds', NULL, '2020-01-01T00:00:00Z')`,
      [poisonId],
    );

    // Omitting expectedAttempts on a queue table declaring `attempts` fails closed.
    await expect(
      completeQueueItem(worker, extGraph, {
        table: "delivery_queue",
        scope: workerScope,
        key: { id: poisonId },
        outcome: "delivered",
      }),
    ).rejects.toMatchObject({ code: "PGCANON_MISSING_LEASE_FENCE" });

    // maxAttempts: 2 allows claims 1 and 2, then stops reclaiming the poison row.
    const c1 = await claimQueueBatch(worker, extGraph, {
      table: "delivery_queue",
      scope: workerScope,
      limit: 5,
      leaseSeconds: 30,
      maxAttempts: 2,
    });
    expect(c1.items).toHaveLength(1);
    expect(c1.items[0]?.["id"]).toBe(poisonId);
    expect(c1.items[0]?.["attempts"]).toBe(1);

    await admin.query(
      `UPDATE app.delivery_queue SET available_at = pg_catalog.now() - interval '5 seconds' WHERE id = $1::uuid`,
      [poisonId],
    );
    const c2 = await claimQueueBatch(worker, extGraph, {
      table: "delivery_queue",
      scope: workerScope,
      limit: 5,
      leaseSeconds: 30,
      maxAttempts: 2,
    });
    expect(c2.items).toHaveLength(1);
    expect(c2.items[0]?.["attempts"]).toBe(2);

    await admin.query(
      `UPDATE app.delivery_queue SET available_at = pg_catalog.now() - interval '5 seconds' WHERE id = $1::uuid`,
      [poisonId],
    );
    const c3 = await claimQueueBatch(worker, extGraph, {
      table: "delivery_queue",
      scope: workerScope,
      limit: 5,
      leaseSeconds: 30,
      maxAttempts: 2,
    });
    expect(c3.items).toHaveLength(0);

    // Explicit unsafeAllowUnfenced: true still works when opted into.
    const unfenced = await completeQueueItem(worker, extGraph, {
      table: "delivery_queue",
      scope: workerScope,
      key: { id: poisonId },
      outcome: "failed",
      unsafeAllowUnfenced: true,
    });
    expect(unfenced.updated).toBe(true);
    expect(unfenced.statusAfter).toBe("failed");
  });
});
