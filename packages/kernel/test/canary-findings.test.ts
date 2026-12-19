/**
 * Core invariant: Pure + live PostgreSQL 18.7 proof for all 5 canary findings:
 * 1) `codecs.doublePrecision`, `codecs.date`, generic `codecs.array(itemCodec)`,
 *    and `scaffoldGraph()` mappings.
 * 2) `FunctionSpec.raisedConstraints` validated in `Graph` and honored by
 *    `definerTransition` `onConstraint` mapping.
 * 3) Non-superuser `verifySchema(migrator, graph, { mode: "exact" })` on a
 *    single-schema (`app`-only) database lacking DB `TEMP` and `public` `CREATE`
 *    (including self-qualified policy expressions and drift detection).
 * 4) `completeQueueItem` configurable status names (`doneStatus`, `failedStatus`,
 *    `pendingStatus`, `outcome`) and `updated_at` auto-stamping without `delivered_at`.
 * 5) `defineFunctionProjection` scalar-returning shorthand (`scalar: codec`) with
 *    `run()`, `.toWire()`, and `.fromWire()`.
 */

import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";
import { emitKernelBootstrapSql } from "../src/bootstrap-sql.js";
import {
  apply,
  asActor,
  asSystem,
  claimQueueBatch,
  codecs,
  col,
  completeQueueItem,
  createPgDriver,
  defineFunctionProjection,
  defineGraph,
  defineProjection,
  definerTransition,
  defineTable,
  emitCatalogGuards,
  isPgCanonInvariantError,
  isPgCodec,
  outputShape,
  type PgDriver,
  run,
  scaffoldGraph,
  sqlTransition,
  verifySchema,
} from "../src/index.js";
import {
  type ClonedDatabaseHandle,
  cloneTemplateDatabase,
  prepareTemplateDatabase,
  type TemplateDatabaseHandle,
} from "../src/testing/index.js";

declare module "vitest" {
  export interface ProvidedContext {
    pgTestConfig: {
      readonly adminUrl: string;
      readonly templateName: string;
      readonly serverVersion: string;
      readonly serverVersionNum: number;
    };
  }
}

const DEFINER_SP = ["pg_catalog", "app", "pg_temp"] as const;
const ACTOR_ALICE = "01940000-0000-7000-8000-0000000000a1";
const UUID_1 = "01940000-0000-7000-8000-000000000101";
const UUID_2 = "01940000-0000-7000-8000-000000000102";

function expectInvariantCode(fn: () => unknown, code: string): void {
  try {
    fn();
  } catch (err) {
    expect(isPgCanonInvariantError(err)).toBe(true);
    if (isPgCanonInvariantError(err)) {
      expect(err.code).toBe(code);
    }
    return;
  }
  throw new Error(`Expected PgCanonInvariantError("${code}")`);
}

// ---------------------------------------------------------------------------
// Single-schema `app`-only Graph shared across all 5 live PG 18.7 proofs
// ---------------------------------------------------------------------------
const appTables = {
  canary_items: defineTable("canary_items", {
    schema: "app",
    scope: { kind: "world", readPolicy: "public" },
    lifecycle: { kind: "mutable" },
    columns: {
      id: col.uuid().default(),
      owner_id: col.uuid(),
      day_bucket: col.date(),
      score: col.doublePrecision(),
      scores: col.array(codecs.doublePrecision),
      tag_ids: col.array(codecs.uuid),
      labels: col.array(codecs.text),
      counts: col.array(codecs.integer),
      big_ids: col.array(codecs.bigint),
      bucket_dates: col.array(codecs.date),
      note: col.text().nullable(),
    },
    primaryKey: ["id"],
    grants: {
      app_web: { select: true, insert: true },
      app_worker: { select: true },
    },
    checks: [{ name: "canary_items_score_nonneg", expression: "canary_items.score >= 0" }],
  }),

  canary_members: defineTable("canary_members", {
    schema: "app",
    scope: { kind: "world", readPolicy: "custom" },
    lifecycle: { kind: "mutable" },
    columns: {
      item_id: col.uuid(),
      member_id: col.uuid(),
    },
    primaryKey: ["item_id", "member_id"],
    grants: {
      app_web: { select: true },
    },
    foreignKeys: [
      {
        name: "canary_members_item_fk",
        columns: ["item_id"],
        referencesTable: "canary_items",
        referencesColumns: ["id"],
        onDelete: "CASCADE",
      },
    ],
  }),

  _scope_secret: defineTable("_scope_secret", {
    schema: "app",
    owner: "invariant_owner",
    scope: { kind: "system" },
    lifecycle: { kind: "mutable" },
    columns: {
      id: col.smallint(),
      secret: col.bytea(),
    },
    primaryKey: ["id"],
    grants: {},
    checks: [{ name: "_scope_secret_singleton" }, { name: "_scope_secret_length" }],
  }),

  _system_audit_secret: defineTable("_system_audit_secret", {
    schema: "app",
    owner: "audit_writer",
    scope: { kind: "system" },
    lifecycle: { kind: "mutable" },
    columns: {
      id: col.smallint(),
      secret: col.bytea(),
    },
    primaryKey: ["id"],
    grants: {},
    checks: [{ name: "_system_audit_secret_singleton" }, { name: "_system_audit_secret_length" }],
  }),

  propagation_queue: defineTable("propagation_queue", {
    schema: "app",
    scope: { kind: "world", readPolicy: "custom" },
    lifecycle: {
      kind: "queue",
      claimable: true,
      mode: "appendOnly",
      retentionDays: 14,
      ageColumn: "created_at",
      mutableDeliveryColumns: ["status", "attempts", "available_at", "updated_at", "last_error"],
      pruneFunction: "app.prune_propagation_queue",
    },
    columns: {
      id: col.uuid().default(),
      status: col.enum("pending", "processing", "propagated", "dead_letter", "queued").default(),
      attempts: col.integer().default(),
      available_at: col.timestamptz().default(),
      updated_at: col.timestamptz().default(),
      created_at: col.timestamptz().default(),
      last_error: col.text().nullable(),
    },
    primaryKey: ["id"],
    grants: {
      app_worker: {
        select: true,
        update: ["status", "attempts", "available_at", "updated_at", "last_error"],
      },
      retention_owner: { select: true, delete: true },
    },
    checks: [{ name: "propagation_queue_status_check" }],
  }),
};

const appRoles = [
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

const canaryGraph = defineGraph(appTables)
  .relations({
    canary_items: {
      members: {
        kind: "many",
        fromTable: "canary_items",
        fromColumns: ["id"],
        toTable: "canary_members",
        toColumns: ["item_id"],
      },
    },
  })
  .roles(appRoles)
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
      name: "enter_actor",
      argTypes: ["uuid"],
      owner: "invariant_owner",
      securityDefiner: true,
      searchPath: DEFINER_SP,
      executeRoles: ["app_web"],
    },
    {
      schema: "app",
      name: "enter_guest",
      argTypes: [],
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
      name: "check_custom_rule",
      argTypes: ["boolean"],
      owner: "invariant_owner",
      securityDefiner: true,
      searchPath: DEFINER_SP,
      executeRoles: ["app_web"],
      raisedConstraints: ["chk_custom_rpc_rule"],
    },
    {
      schema: "app",
      name: "imprint_pulse",
      argTypes: [],
      owner: "invariant_owner",
      securityDefiner: true,
      searchPath: DEFINER_SP,
      executeRoles: ["app_web"],
    },
    {
      schema: "app",
      name: "big_pulse",
      argTypes: [],
      owner: "invariant_owner",
      securityDefiner: true,
      searchPath: DEFINER_SP,
      executeRoles: ["app_web"],
    },
    {
      schema: "app",
      name: "sample_weights",
      argTypes: [],
      owner: "invariant_owner",
      securityDefiner: true,
      searchPath: DEFINER_SP,
      executeRoles: ["app_web"],
    },
    {
      schema: "app",
      name: "prune_propagation_queue",
      argTypes: ["integer"],
      owner: "retention_owner",
      securityDefiner: true,
      searchPath: DEFINER_SP,
      executeRoles: ["app_worker"],
    },
  ])
  .policies([
    // Self-qualified `app.canary_items.owner_id` AND `canary_items.id` inside EXISTS
    // directly exercises Finding 3 scratch-table rewriting & stripping in `app`.
    {
      table: "canary_items",
      name: "canary_items_web_scope_ceiling",
      permissive: false,
      command: "SELECT",
      roles: ["app_web"],
      using:
        "(app.web_scope_proven() AND (pg_catalog.current_setting('app.scope_kind', true) = 'actor'))",
    },
    {
      table: "canary_items",
      name: "canary_items_web_select",
      permissive: true,
      command: "SELECT",
      roles: ["app_web"],
      using:
        "(app.canary_items.owner_id = (pg_catalog.current_setting('app.actor_id', true))::uuid OR EXISTS (SELECT 1 FROM app.canary_members m WHERE m.item_id = canary_items.id AND m.member_id = (pg_catalog.current_setting('app.actor_id', true))::uuid))",
    },
    {
      table: "canary_items",
      name: "canary_items_web_insert_ceiling",
      permissive: false,
      command: "INSERT",
      roles: ["app_web"],
      withCheck:
        "(app.web_scope_proven() AND (pg_catalog.current_setting('app.scope_kind', true) = 'actor'))",
    },
    {
      table: "canary_items",
      name: "canary_items_web_insert",
      permissive: true,
      command: "INSERT",
      roles: ["app_web"],
      withCheck:
        "(app.canary_items.owner_id = (pg_catalog.current_setting('app.actor_id', true))::uuid)",
    },
    {
      table: "canary_items",
      name: "canary_items_worker_scope_ceiling",
      permissive: false,
      command: "SELECT",
      roles: ["app_worker"],
      using: "(pg_catalog.current_setting('app.scope_kind', true) = 'worker')",
    },
    {
      table: "canary_items",
      name: "canary_items_worker_select",
      permissive: true,
      command: "SELECT",
      roles: ["app_worker"],
      using: "true",
    },
    {
      table: "canary_members",
      name: "canary_members_web_scope_ceiling",
      permissive: false,
      command: "SELECT",
      roles: ["app_web"],
      using:
        "(app.web_scope_proven() AND (pg_catalog.current_setting('app.scope_kind', true) = 'actor'))",
    },
    {
      table: "canary_members",
      name: "canary_members_web_select",
      permissive: true,
      command: "SELECT",
      roles: ["app_web"],
      using: "(member_id = (pg_catalog.current_setting('app.actor_id', true))::uuid)",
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
    {
      table: "propagation_queue",
      name: "propagation_queue_worker_scope_ceiling",
      permissive: false,
      command: "ALL",
      roles: ["app_worker"],
      using: "(pg_catalog.current_setting('app.scope_kind', true) = 'worker')",
      withCheck: "(pg_catalog.current_setting('app.scope_kind', true) = 'worker')",
    },
    {
      table: "propagation_queue",
      name: "propagation_queue_worker_select",
      permissive: true,
      command: "SELECT",
      roles: ["app_worker"],
      using: "true",
    },
    {
      table: "propagation_queue",
      name: "propagation_queue_worker_update",
      permissive: true,
      command: "UPDATE",
      roles: ["app_worker"],
      using: "true",
      withCheck: "true",
    },
    {
      table: "propagation_queue",
      name: "propagation_queue_retention_all",
      permissive: true,
      command: "ALL",
      roles: ["retention_owner"],
      using: "true",
      withCheck: "true",
    },
  ]);

const customRuleTransition = definerTransition<
  { readonly ok: boolean },
  { readonly ok: typeof codecs.boolean },
  never,
  "CustomRuleBlocked",
  readonly ["actor"]
>(canaryGraph, {
  name: "canary.check_custom_rule",
  functionName: "app.check_custom_rule",
  argTypes: ["boolean"],
  args: ({ input }) => [input.ok],
  scopes: ["actor"],
  touchesTables: [],
  selectColumns: [{ sqlExpr: "ok::text", alias: "ok" }],
  onConstraint: {
    chk_custom_rpc_rule: "CustomRuleBlocked",
  },
  output: outputShape({ ok: codecs.boolean }),
});

const pulseProjection = defineFunctionProjection(canaryGraph, {
  name: "canary.imprint_pulse",
  functionName: "app.imprint_pulse",
  argTypes: [],
  args: () => [],
  cardinality: "one",
  scopes: ["actor"],
  scalar: codecs.jsonb,
});

const bigPulseProjection = defineFunctionProjection(canaryGraph, {
  name: "canary.big_pulse",
  functionName: "app.big_pulse",
  argTypes: [],
  args: () => [],
  cardinality: "one",
  scopes: ["actor"],
  scalar: codecs.bigint,
});

const sampleWeightsProjection = defineFunctionProjection(canaryGraph, {
  name: "canary.sample_weights",
  functionName: "app.sample_weights",
  argTypes: [],
  args: () => [],
  cardinality: "many",
  scopes: ["actor"],
  scalar: codecs.doublePrecision,
  limit: 10,
});

const itemsProjection = defineProjection(canaryGraph, {
  name: "canary.list_items",
  from: "canary_items",
  alias: "ci",
  cardinality: "many",
  scopes: ["actor"],
  select: ({ cols }) => ({
    id: cols.id,
    day_bucket: cols.day_bucket,
    score: cols.score,
    scores: cols.scores,
    tag_ids: cols.tag_ids,
    labels: cols.labels,
    counts: cols.counts,
    big_ids: cols.big_ids,
    bucket_dates: cols.bucket_dates,
  }),
  where: ({ cols, expr }) => expr.eq(cols.owner_id, expr.param(ACTOR_ALICE, codecs.uuid)),
  orderBy: ({ cols, expr }) => [expr.asc(cols.day_bucket)],
  limit: 10,
});

const CANARY_MIGRATION_SQL = `
CREATE TABLE app.canary_items (
  id uuid PRIMARY KEY DEFAULT uuidv7(),
  owner_id uuid NOT NULL,
  day_bucket date NOT NULL,
  score double precision NOT NULL,
  scores double precision[] NOT NULL DEFAULT '{}'::double precision[],
  tag_ids uuid[] NOT NULL DEFAULT '{}'::uuid[],
  labels text[] NOT NULL DEFAULT '{}'::text[],
  counts integer[] NOT NULL DEFAULT '{}'::integer[],
  big_ids bigint[] NOT NULL DEFAULT '{}'::bigint[],
  bucket_dates date[] NOT NULL DEFAULT '{}'::date[],
  note text,
  CONSTRAINT canary_items_score_nonneg CHECK (score >= 0)
);
ALTER TABLE app.canary_items OWNER TO migrator;

CREATE TABLE app.canary_members (
  item_id uuid NOT NULL,
  member_id uuid NOT NULL,
  PRIMARY KEY (item_id, member_id),
  CONSTRAINT canary_members_item_fk FOREIGN KEY (item_id) REFERENCES app.canary_items (id) ON DELETE CASCADE
);
ALTER TABLE app.canary_members OWNER TO migrator;

CREATE TABLE app.propagation_queue (
  id uuid PRIMARY KEY DEFAULT uuidv7(),
  status text NOT NULL DEFAULT 'pending',
  attempts integer NOT NULL DEFAULT 0,
  available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  updated_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  last_error text,
  CONSTRAINT propagation_queue_status_check
    CHECK (status IN ('pending', 'processing', 'propagated', 'dead_letter', 'queued'))
);
ALTER TABLE app.propagation_queue OWNER TO migrator;

CREATE OR REPLACE FUNCTION app.check_custom_rule(p_ok boolean)
RETURNS TABLE(ok boolean)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, app, pg_temp
AS $$
BEGIN
  IF NOT p_ok THEN
    RAISE EXCEPTION 'custom rpc invariant violated'
      USING ERRCODE = '23514', CONSTRAINT = 'chk_custom_rpc_rule';
  END IF;
  RETURN QUERY SELECT true;
END;
$$;
ALTER FUNCTION app.check_custom_rule(boolean) OWNER TO invariant_owner;
REVOKE ALL ON FUNCTION app.check_custom_rule(boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.check_custom_rule(boolean) TO app_web;

CREATE OR REPLACE FUNCTION app.imprint_pulse()
RETURNS jsonb
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, app, pg_temp
AS $$
  SELECT jsonb_build_object('beats', 42, 'mode', 'steady');
$$;
ALTER FUNCTION app.imprint_pulse() OWNER TO invariant_owner;
REVOKE ALL ON FUNCTION app.imprint_pulse() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.imprint_pulse() TO app_web;

CREATE OR REPLACE FUNCTION app.big_pulse()
RETURNS bigint
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, app, pg_temp
AS $$
  SELECT 9007199254740993::bigint;
$$;
ALTER FUNCTION app.big_pulse() OWNER TO invariant_owner;
REVOKE ALL ON FUNCTION app.big_pulse() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.big_pulse() TO app_web;

CREATE OR REPLACE FUNCTION app.sample_weights()
RETURNS SETOF double precision
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, app, pg_temp
AS $$
  SELECT v FROM pg_catalog.unnest(ARRAY[0.25, 1.5, 3.141592653589793]::double precision[]) AS v;
$$;
ALTER FUNCTION app.sample_weights() OWNER TO invariant_owner;
REVOKE ALL ON FUNCTION app.sample_weights() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.sample_weights() TO app_web;

CREATE OR REPLACE FUNCTION app.prune_propagation_queue(p_retention_days integer)
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, app, pg_temp
AS $$
DECLARE
  v_deleted bigint;
BEGIN
  DELETE FROM app.propagation_queue
   WHERE status = 'propagated'
     AND created_at < pg_catalog.now() - pg_catalog.make_interval(days => p_retention_days);
  GET DIAGNOSTICS v_deleted = ROW_COUNT;
  RETURN v_deleted;
END;
$$;
ALTER FUNCTION app.prune_propagation_queue(integer) OWNER TO retention_owner;
REVOKE ALL ON FUNCTION app.prune_propagation_queue(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.prune_propagation_queue(integer) TO app_worker;
`;

describe("Canary findings — pure unit contracts", () => {
  it("validates codecs.doublePrecision, codecs.date, and codecs.array(itemCodec)", () => {
    expect(codecs.date.decode("2026-12-19")).toBe("2026-12-19");
    expectInvariantCode(() => codecs.date.decode("2026-02-30"), "PGCANON_INVALID_DATE");

    expect(isPgCodec(codecs.doublePrecision)).toBe(true);
    expect(codecs.doublePrecision.pgType).toBe("double precision");
    expect(codecs.doublePrecision.decode("3.141592653589793")).toBe(Math.PI);
    expect(codecs.doublePrecision.decode("1e-12")).toBe(1e-12);
    expect(codecs.doublePrecision.decodeJson(2.5)).toBe(2.5);
    expect(codecs.doublePrecision.decodeJson("2.5")).toBe(2.5);
    expect(codecs.doublePrecision.encode(-42.5)).toBe(-42.5);
    expect(codecs.doublePrecision.fromWire(codecs.doublePrecision.toWire(1.25))).toBe(1.25);

    for (const bad of ["NaN", "Infinity", "-Infinity", "0x10", "1e400", ""]) {
      expectInvariantCode(() => codecs.doublePrecision.decode(bad), "PGCANON_INVALID_DOUBLE");
      expectInvariantCode(() => codecs.doublePrecision.decodeJson(bad), "PGCANON_JSON_DOUBLE");
    }
    for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      expectInvariantCode(() => codecs.doublePrecision.encode(bad), "PGCANON_NON_FINITE_DOUBLE");
      expectInvariantCode(() => codecs.doublePrecision.toWire(bad), "PGCANON_NON_FINITE_DOUBLE");
      expectInvariantCode(() => codecs.doublePrecision.fromWire(bad), "PGCANON_WIRE_DOUBLE");
      expectInvariantCode(() => codecs.doublePrecision.decodeJson(bad), "PGCANON_JSON_DOUBLE");
    }

    const floatArr = codecs.array(codecs.doublePrecision);
    const bigArr = codecs.array(codecs.bigint);
    const dateArr = codecs.array(codecs.date);
    expect(isPgCodec(floatArr)).toBe(true);
    expect(floatArr.pgType).toBe("double precision[]");
    expect(codecs.array(codecs.text)).toBe(codecs.textArray);
    expect(codecs.array(codecs.uuid)).toBe(codecs.uuidArray);
    expect(floatArr.encode([])).toBe("{}");
    expect(floatArr.encode([1.5, -2.25])).toBe('{"1.5","-2.25"}');
    expect(floatArr.decode("[1.5,-2.25]")).toEqual([1.5, -2.25]);
    expect(bigArr.encode([9007199254740993n, -7n])).toBe('{"9007199254740993","-7"}');
    expect(bigArr.decode('["9007199254740993","-7"]')).toEqual([9007199254740993n, -7n]);
    expect(bigArr.fromWire(bigArr.toWire([9007199254740993n]))).toEqual([9007199254740993n]);
    expect(dateArr.encode(["2026-12-19"])).toBe('{"2026-12-19"}');
    expect(dateArr.decode('["2026-12-19"]')).toEqual(["2026-12-19"]);

    expectInvariantCode(() => codecs.array(floatArr), "PGCANON_NESTED_ARRAY_CODEC");
    expectInvariantCode(() => floatArr.decode("[[1,2],[3,4]]"), "PGCANON_MULTIDIM_ARRAY");
    expectInvariantCode(() => floatArr.decodeJson([[1, 2]]), "PGCANON_MULTIDIM_ARRAY");
    expectInvariantCode(
      () => floatArr.encode([[1]] as unknown as readonly number[]),
      "PGCANON_MULTIDIM_ARRAY",
    );
    expectInvariantCode(
      () => floatArr.toWire([[1]] as unknown as readonly number[]),
      "PGCANON_MULTIDIM_ARRAY",
    );
    expectInvariantCode(() => floatArr.fromWire([[1]]), "PGCANON_MULTIDIM_ARRAY");
  });

  it("validates FunctionSpec.raisedConstraints and scopes acceptance to target definerTransition", () => {
    expectInvariantCode(
      () =>
        defineGraph(appTables).functions([
          {
            schema: "app",
            name: "bad_fn",
            argTypes: [],
            owner: "invariant_owner",
            securityDefiner: true,
            searchPath: DEFINER_SP,
            executeRoles: ["app_web"],
            raisedConstraints: ["bad name; DROP TABLE x"],
          },
        ]),
      "PGCANON_INVALID_IDENTIFIER",
    );

    expectInvariantCode(
      () =>
        definerTransition(canaryGraph, {
          name: "canary.undeclared_constraint",
          functionName: "app.check_custom_rule",
          argTypes: ["boolean"],
          args: () => [true],
          selectColumns: [{ sqlExpr: "ok::text", alias: "ok" }],
          scopes: ["actor"],
          touchesTables: [],
          onConstraint: { chk_never_declared: "Nope" },
          output: outputShape({ ok: codecs.boolean }),
        }),
      "PGCANON_UNKNOWN_CONSTRAINT",
    );

    expectInvariantCode(
      () =>
        sqlTransition(canaryGraph, {
          name: "canary.sql_cannot_claim_fn_constraint",
          scopes: ["actor"],
          touchesTables: ["canary_items"],
          onConstraint: { chk_custom_rpc_rule: "Blocked" },
          output: outputShape({ id: codecs.uuid }),
          execute: async () => ({ kind: "rejected", reason: { kind: "NotFound" } }),
        }),
      "PGCANON_UNKNOWN_CONSTRAINT",
    );
  });

  it("compiles scalar defineFunctionProjection and rejects conflicting scalar + columns/output", () => {
    const plan = pulseProjection.compile(asActor(ACTOR_ALICE), {});
    expect(plan.strategy).toBe("lateral");
    if (plan.strategy === "lateral") {
      expect(plan.query.sql).toBe(
        [
          "/* pgcanon:op=canary.imprint_pulse */",
          'SELECT f."__pgcanon_scalar"::text AS "__pgcanon_scalar"',
          '  FROM app.imprint_pulse() AS f("__pgcanon_scalar")',
          " LIMIT $1::integer",
        ].join("\n"),
      );
      expect(plan.query.params).toEqual([1]);
    }

    expectInvariantCode(
      () =>
        defineFunctionProjection(canaryGraph, {
          name: "canary.bad_scalar_and_columns",
          functionName: "app.imprint_pulse",
          argTypes: [],
          args: () => [],
          cardinality: "one",
          scopes: ["actor"],
          scalar: codecs.jsonb,
          columns: { beats: "beats" },
        } as never),
      "PGCANON_CONFLICTING_SCALAR_SPEC",
    );

    expectInvariantCode(
      () =>
        defineFunctionProjection(canaryGraph, {
          name: "canary.bad_scalar_codec",
          functionName: "app.imprint_pulse",
          argTypes: [],
          args: () => [],
          cardinality: "one",
          scopes: ["actor"],
          scalar: { name: "fake" } as never,
        }),
      "PGCANON_INVALID_CODEC",
    );
  });
});

describe("Canary findings — live PostgreSQL 18.7 proof", () => {
  let template: TemplateDatabaseHandle;
  let clone: ClonedDatabaseHandle;
  let admin: PgDriver;
  let migrator: PgDriver;
  let web: PgDriver;
  let worker: PgDriver;
  let readonlyRole: PgDriver;

  beforeAll(async () => {
    const cfg = inject("pgTestConfig");
    template = await prepareTemplateDatabase({
      adminUrl: cfg.adminUrl,
      templateName: `pgc_canary_tpl_${process.pid}`,
      migratorPassword: "pgcanon_migrator",
      connectRoles: ["migrator", "app_web", "app_worker"],
      migrations: [
        {
          name: "0001_kernel_bootstrap.sql",
          sql: emitKernelBootstrapSql({ includeSystemTables: false }),
          runAs: "admin",
        },
        {
          name: "0002_canary_schema.sql",
          sql: CANARY_MIGRATION_SQL,
          runAs: "admin",
        },
        {
          name: "0003_canary_guards.sql",
          sql: emitCatalogGuards(canaryGraph)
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
      `pgc_canary_${process.pid}`,
    );

    admin = createPgDriver({ connectionString: clone.urlFor("postgres"), max: 4 });
    migrator = createPgDriver({
      connectionString: clone.urlFor("migrator", "pgcanon_migrator"),
      max: 2,
    });
    web = createPgDriver({ connectionString: clone.urlFor("app_web", "pgcanon_app_web"), max: 4 });
    worker = createPgDriver({
      connectionString: clone.urlFor("app_worker", "pgcanon_app_worker"),
      max: 4,
    });

    // Provision a no-TEMP, no-CREATE verifier role to prove fail-closed behavior.
    await admin.query(`
      DO $$
      BEGIN
        IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'canary_no_priv_verifier') THEN
          CREATE ROLE canary_no_priv_verifier LOGIN PASSWORD 'pgcanon_no_priv' NOBYPASSRLS;
        END IF;
      END $$;
      ALTER ROLE canary_no_priv_verifier SET TimeZone = 'UTC';
      ALTER ROLE canary_no_priv_verifier SET DateStyle = 'ISO, YMD';
      GRANT CONNECT ON DATABASE ${clone.dbName} TO canary_no_priv_verifier;
      GRANT USAGE ON SCHEMA app TO canary_no_priv_verifier;
      GRANT SELECT ON ALL TABLES IN SCHEMA app TO canary_no_priv_verifier;
      REVOKE TEMP ON DATABASE ${clone.dbName} FROM PUBLIC, migrator, canary_no_priv_verifier;
      REVOKE CREATE ON SCHEMA public FROM PUBLIC, migrator, canary_no_priv_verifier;
      GRANT CREATE ON SCHEMA app TO migrator;
    `);
    readonlyRole = createPgDriver({
      connectionString: clone.urlFor("canary_no_priv_verifier", "pgcanon_no_priv"),
      max: 2,
    });

    // Seed canary items and queue row.
    await admin.query(
      `INSERT INTO app.canary_items
         (id, owner_id, day_bucket, score, scores, tag_ids, labels, counts, big_ids, bucket_dates, note)
       VALUES
         ($1::uuid, $2::uuid, '2026-12-19', 3.141592653589793,
          ARRAY[0.5, -1.25, 1e-12]::double precision[],
          ARRAY[$3::uuid, $4::uuid]::uuid[],
          ARRAY['alpha', 'quote"here', 'back\\slash']::text[],
          ARRAY[1, -2, 42]::integer[],
          ARRAY[9007199254740993, -9007199254740993]::bigint[],
          ARRAY['2026-01-01', '2026-12-19']::date[],
          'canary')`,
      [UUID_1, ACTOR_ALICE, UUID_1, UUID_2],
    );
    await admin.query(
      `INSERT INTO app.propagation_queue (id, status, attempts, available_at, updated_at)
       VALUES ($1::uuid, 'pending', 0, pg_catalog.now() - interval '5 seconds', '2020-01-01T00:00:00Z')`,
      [UUID_2],
    );
  });

  afterAll(async () => {
    await Promise.allSettled([
      readonlyRole?.close(),
      worker?.close(),
      web?.close(),
      migrator?.close(),
      admin?.close(),
    ]);
    if (clone !== undefined) await clone.drop().catch(() => {});
    if (template !== undefined) await template.drop().catch(() => {});
  });

  it("Finding 1: round-trips doublePrecision, date, and typed arrays on PG 18.7 and scaffolds them", async () => {
    const res = await run(web, itemsProjection, asActor(ACTOR_ALICE), {});
    expect(res.status).toBe("ok");
    if (res.status === "ok") {
      expect(res.value).toHaveLength(1);
      const row = res.value[0];
      expect(row?.day_bucket).toBe("2026-12-19");
      expect(row?.score).toBe(Math.PI);
      expect(row?.scores).toEqual([0.5, -1.25, 1e-12]);
      expect(row?.tag_ids).toEqual([UUID_1, UUID_2]);
      expect(row?.labels).toEqual(["alpha", 'quote"here', "back\\slash"]);
      expect(row?.counts).toEqual([1, -2, 42]);
      expect(row?.big_ids).toEqual([9007199254740993n, -9007199254740993n]);
      expect(row?.bucket_dates).toEqual(["2026-01-01", "2026-12-19"]);
    }

    // Verify nested JSON path + NaN / Infinity / 2D array rejection directly from PG 18.7 output.
    const jsonRes = await admin.query<{
      readonly obj: string;
      readonly nan_arr: string;
      readonly md_float: string;
      readonly md_big: string;
      readonly empty_big: string;
    }>(
      `SELECT pg_catalog.json_build_object(
                'score', ${codecs.doublePrecision.sqlJsonExpr("score")},
                'scores', ${codecs.array(codecs.doublePrecision).sqlJsonExpr("scores")},
                'big_ids', ${codecs.array(codecs.bigint).sqlJsonExpr("big_ids")}
              )::text AS obj,
              ${codecs.array(codecs.doublePrecision).sqlExpr("ARRAY[1.0, 'NaN'::double precision]")} AS nan_arr,
              ${codecs.array(codecs.doublePrecision).sqlExpr("ARRAY[[1.0, 2.0], [3.0, 4.0]]::double precision[][]")} AS md_float,
              ${codecs.array(codecs.bigint).sqlExpr("ARRAY[[1, 2], [3, 4]]::bigint[][]")} AS md_big,
              ${codecs.array(codecs.bigint).sqlExpr("ARRAY[]::bigint[]")} AS empty_big
         FROM app.canary_items
        WHERE id = $1::uuid`,
      [UUID_1],
    );
    const j = jsonRes.rows[0];
    expect(j).toBeDefined();
    const parsedObj = JSON.parse(j?.obj ?? "{}") as {
      readonly score: number;
      readonly scores: readonly number[];
      readonly big_ids: readonly string[];
    };
    expect(codecs.doublePrecision.decodeJson(parsedObj.score)).toBe(Math.PI);
    expect(codecs.array(codecs.doublePrecision).decodeJson(parsedObj.scores)).toEqual([
      0.5, -1.25, 1e-12,
    ]);
    expect(codecs.array(codecs.bigint).decodeJson(parsedObj.big_ids)).toEqual([
      9007199254740993n,
      -9007199254740993n,
    ]);
    expect(codecs.array(codecs.bigint).decode(j?.empty_big ?? "")).toEqual([]);
    expectInvariantCode(
      () => codecs.array(codecs.doublePrecision).decode(j?.nan_arr ?? ""),
      "PGCANON_JSON_DOUBLE",
    );
    expectInvariantCode(
      () => codecs.array(codecs.doublePrecision).decode(j?.md_float ?? ""),
      "PGCANON_MULTIDIM_ARRAY",
    );
    expectInvariantCode(
      () => codecs.array(codecs.bigint).decode(j?.md_big ?? ""),
      "PGCANON_MULTIDIM_ARRAY",
    );

    // Parameter encoding round-trip through PG 18.7 array casts.
    const encodedRes = await admin.query<{
      readonly floats: string;
      readonly bigs: string;
      readonly uuids: string;
      readonly dates: string;
    }>(
      `SELECT ${codecs.array(codecs.doublePrecision).sqlExpr("$1::double precision[]")} AS floats,
              ${codecs.array(codecs.bigint).sqlExpr("$2::bigint[]")} AS bigs,
              ${codecs.array(codecs.uuid).sqlExpr("$3::uuid[]")} AS uuids,
              ${codecs.array(codecs.date).sqlExpr("$4::date[]")} AS dates`,
      [
        codecs.array(codecs.doublePrecision).encode([2.5, -1.25]),
        codecs.array(codecs.bigint).encode([9007199254740993n, 0n]),
        codecs.array(codecs.uuid).encode([UUID_1, UUID_2]),
        codecs.array(codecs.date).encode(["2026-12-19"]),
      ],
    );
    const enc = encodedRes.rows[0];
    expect(codecs.array(codecs.doublePrecision).decode(enc?.floats ?? "")).toEqual([2.5, -1.25]);
    expect(codecs.array(codecs.bigint).decode(enc?.bigs ?? "")).toEqual([9007199254740993n, 0n]);
    expect(codecs.array(codecs.uuid).decode(enc?.uuids ?? "")).toEqual([UUID_1, UUID_2]);
    expect(codecs.array(codecs.date).decode(enc?.dates ?? "")).toEqual(["2026-12-19"]);

    const scaffolded = await scaffoldGraph(admin, { schema: "app" });
    expect(scaffolded.source).toContain(
      'import { codecs, col, defineGraph, defineTable } from "@pgcanon/kernel";',
    );
    expect(scaffolded.source).toContain("score: col.doublePrecision(),");
    expect(scaffolded.source).toContain("scores: col.array(codecs.doublePrecision).default(),");
    expect(scaffolded.source).toContain("tag_ids: col.uuidArray().default(),");
    expect(scaffolded.source).toContain("labels: col.textArray().default(),");
    expect(scaffolded.source).toContain("counts: col.array(codecs.integer).default(),");
    expect(scaffolded.source).toContain("big_ids: col.array(codecs.bigint).default(),");
    expect(scaffolded.source).toContain("bucket_dates: col.array(codecs.date).default(),");
    expect(scaffolded.source).toContain("day_bucket: col.date(),");
  });

  it("Finding 2: maps synthetic SECURITY DEFINER RAISE CONSTRAINT via FunctionSpec.raisedConstraints", async () => {
    const blocked = await apply(web, customRuleTransition, asActor(ACTOR_ALICE), { ok: false });
    expect(blocked.status).toBe("rejected");
    if (blocked.status === "rejected") {
      expect(blocked.reason).toEqual({
        kind: "ConstraintViolation",
        code: "CustomRuleBlocked",
        constraint: "chk_custom_rpc_rule",
      });
    }

    const ok = await apply(web, customRuleTransition, asActor(ACTOR_ALICE), { ok: true });
    expect(ok.status).toBe("applied");
    if (ok.status === "applied") {
      expect(ok.value).toEqual({ ok: true });
    }
  });

  it("Finding 3: verifies single-schema app-only DB as non-superuser migrator without TEMP or public CREATE", async () => {
    const privs = await migrator.query<{
      readonly can_temp: string;
      readonly can_public_create: string;
      readonly can_app_create: string;
    }>(
      `SELECT pg_catalog.has_database_privilege(pg_catalog.current_database(), 'TEMP')::text AS can_temp,
              pg_catalog.has_schema_privilege('public', 'CREATE')::text AS can_public_create,
              pg_catalog.has_schema_privilege('app', 'CREATE')::text AS can_app_create`,
    );
    expect(privs.rows[0]).toEqual({
      can_temp: "false",
      can_public_create: "false",
      can_app_create: "true",
    });

    const cleanReport = await verifySchema(migrator, canaryGraph, { mode: "exact" });
    expect(cleanReport.diagnostics).toEqual([]);
    expect(cleanReport.ok).toBe(true);

    // Confirm no leftover __pgcanon_dp_* scratch tables remain in `app`.
    const leftovers = await admin.query<{ readonly relname: string }>(
      `SELECT c.relname
         FROM pg_catalog.pg_class c
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'app' AND c.relname LIKE '__pgcanon_dp_%'`,
    );
    expect(leftovers.rows).toEqual([]);

    // Role with neither TEMP nor CREATE still fails closed.
    const unavailable = await verifySchema(readonlyRole, canaryGraph, { mode: "exact" });
    expect(unavailable.ok).toBe(false);
    expect(unavailable.diagnostics.some((d) => d.code === "POLICY_VERIFICATION_UNAVAILABLE")).toBe(
      true,
    );

    // Tamper live policy -> exact verifySchema catches drift on the same single-schema DB.
    await admin.query(`ALTER POLICY canary_items_web_select ON app.canary_items USING (true)`);
    try {
      const drifted = await verifySchema(migrator, canaryGraph, { mode: "exact" });
      expect(drifted.ok).toBe(false);
      expect(drifted.diagnostics.some((d) => d.object.includes("canary_items_web_select"))).toBe(
        true,
      );
    } finally {
      await admin.query(
        `ALTER POLICY canary_items_web_select ON app.canary_items USING ((app.canary_items.owner_id = (pg_catalog.current_setting('app.actor_id', true))::uuid OR EXISTS (SELECT 1 FROM app.canary_members m WHERE m.item_id = canary_items.id AND m.member_id = (pg_catalog.current_setting('app.actor_id', true))::uuid)))`,
      );
    }
  });

  it("Finding 4: completeQueueItem supports custom doneStatus/failedStatus/pendingStatus and auto-stamps updated_at without delivered_at", async () => {
    const workerScope = asSystem("worker:propagator");

    const batch = await claimQueueBatch(worker, canaryGraph, {
      table: "propagation_queue",
      scope: workerScope,
      limit: 1,
      leaseSeconds: 30,
    });
    expect(batch.items).toHaveLength(1);
    const id = batch.items[0]?.["id"] as string;
    const attempts = batch.items[0]?.["attempts"] as number;
    expect(id).toBe(UUID_2);
    expect(attempts).toBe(1);

    // Retry outcome maps to custom pendingStatus and auto-stamps updated_at.
    const retried = await completeQueueItem(worker, canaryGraph, {
      table: "propagation_queue",
      scope: workerScope,
      key: { id },
      outcome: "retry",
      pendingStatus: "queued",
      retryDelaySeconds: 0,
      expectedAttempts: attempts,
    });
    expect(retried.updated).toBe(true);

    const afterRetry = await admin.query<{ readonly status: string; readonly updated_at: string }>(
      `SELECT status, app.canonical_instant(updated_at) AS updated_at
         FROM app.propagation_queue WHERE id = $1::uuid`,
      [id],
    );
    expect(afterRetry.rows[0]?.status).toBe("queued");
    expect((afterRetry.rows[0]?.updated_at ?? "") > "2020-01-01T00:00:00.000000Z").toBe(true);

    // Re-claim with custom pendingStatus and complete with doneStatus: "propagated".
    const reclaimed = await claimQueueBatch(worker, canaryGraph, {
      table: "propagation_queue",
      scope: workerScope,
      limit: 1,
      leaseSeconds: 30,
      pendingStatus: "queued",
    });
    expect(reclaimed.items).toHaveLength(1);
    const attempts2 = reclaimed.items[0]?.["attempts"] as number;
    expect(attempts2).toBe(2);

    // Stale fence fails cleanly.
    const stale = await completeQueueItem(worker, canaryGraph, {
      table: "propagation_queue",
      scope: workerScope,
      key: { id },
      outcome: "delivered",
      doneStatus: "propagated",
      expectedAttempts: 1,
    });
    expect(stale.updated).toBe(false);

    // Conflicting status + outcome fails closed.
    await expect(
      completeQueueItem(worker, canaryGraph, {
        table: "propagation_queue",
        scope: workerScope,
        key: { id },
        status: "delivered",
        outcome: "delivered",
      }),
    ).rejects.toMatchObject({ code: "PGCANON_INVALID_QUEUE_STATUS" });

    // Custom doneStatus stamps updated_at without requiring delivered_at.
    const done = await completeQueueItem(worker, canaryGraph, {
      table: "propagation_queue",
      scope: workerScope,
      key: { id },
      outcome: "delivered",
      doneStatus: "propagated",
      expectedAttempts: attempts2,
    });
    expect(done.updated).toBe(true);

    const afterDone = await admin.query<{ readonly status: string; readonly updated_at: string }>(
      `SELECT status, app.canonical_instant(updated_at) AS updated_at
         FROM app.propagation_queue WHERE id = $1::uuid`,
      [id],
    );
    expect(afterDone.rows[0]?.status).toBe("propagated");
    expect((afterDone.rows[0]?.updated_at ?? "") >= (afterRetry.rows[0]?.updated_at ?? "")).toBe(
      true,
    );
  });

  it("Finding 5: runs scalar defineFunctionProjection directly for jsonb, bigint, and SETOF double precision", async () => {
    const pulse = await run(web, pulseProjection, asActor(ACTOR_ALICE), {});
    expect(pulse.status).toBe("ok");
    if (pulse.status === "ok") {
      expect(pulse.value).toEqual({ beats: 42, mode: "steady" });
      const wire = pulseProjection.toWire(pulse.value);
      expect(pulseProjection.fromWire(wire)).toEqual({ beats: 42, mode: "steady" });
    }

    const big = await run(web, bigPulseProjection, asActor(ACTOR_ALICE), {});
    expect(big.status).toBe("ok");
    if (big.status === "ok") {
      expect(big.value).toBe(9007199254740993n);
      const wire = bigPulseProjection.toWire(big.value);
      expect(wire).toBe("9007199254740993");
      expect(bigPulseProjection.fromWire(wire)).toBe(9007199254740993n);
    }

    const weights = await run(web, sampleWeightsProjection, asActor(ACTOR_ALICE), {});
    expect(weights.status).toBe("ok");
    if (weights.status === "ok") {
      expect(weights.value).toEqual([0.25, 1.5, Math.PI]);
      const wire = sampleWeightsProjection.toWire(weights.value);
      expect(sampleWeightsProjection.fromWire(wire)).toEqual([0.25, 1.5, Math.PI]);
    }
  });
});
