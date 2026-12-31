/**
 * Core invariant: Advisory-locked, applied-only command receipt protocol plus
 * kernel RFC 9562 UUIDv7 generator. Uses `pg_advisory_xact_lock` in `apply`
 * and non-blocking `pg_try_advisory_xact_lock` in `preview`, fingerprints via
 * pure canonical JSON + SHA-256, and restores exact codec types on replay.
 * Every receipt query is traced, then counted, then sent (`sendReceiptQuery`).
 */

import { createHash, randomBytes } from "node:crypto";
import {
  type AnyScope,
  canonicalJsonStringify,
  type IdempotencyDescriptor,
  PgCanonInvariantError,
  type PgConnection,
  type PgDatabaseError,
  type PgQueryResult,
  type ScopeRuntimeContext,
  type TxIsolation,
} from "@pgcanon/core";
import {
  CANONICAL_FINGERPRINT_VERSION,
  quoteDoubleIdent,
  type ResolvedReceiptStore,
  resolveReceiptStoreSpec,
} from "@pgcanon/core/internal";
import { assertWellFormedNoNul, type TraceEvent } from "./exec-scope.js";

/** RFC 9562 UUIDv7 generator for pure deterministic `decide({ newId })` injection. */
export function mintUuidV7(nowMs = Date.now()): string {
  const bytes = randomBytes(16);
  const ts = BigInt(nowMs);
  bytes[0] = Number((ts >> 40n) & 0xffn);
  bytes[1] = Number((ts >> 32n) & 0xffn);
  bytes[2] = Number((ts >> 24n) & 0xffn);
  bytes[3] = Number((ts >> 16n) & 0xffn);
  bytes[4] = Number((ts >> 8n) & 0xffn);
  bytes[5] = Number(ts & 0xffn);
  bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x70;
  bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80;
  const hex = bytes.toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

export function computeCommandFingerprint(canonicalInput: unknown): string {
  const canonicalJson = canonicalJsonStringify(canonicalInput);
  return createHash("sha256")
    .update(`v${CANONICAL_FINGERPRINT_VERSION}:${canonicalJson}`, "utf8")
    .digest("hex");
}

export interface KernelReceiptDescriptor {
  readonly tenantId: string;
  readonly scopeKind: "tenant" | "system";
  readonly principalKey: string | null;
  readonly transitionName: string;
  readonly idempotencyKey: string;
  readonly canonicalInput: unknown;
  readonly outcomeSchemaVersion?: number | undefined;
  /** Schema-qualified receipt table (validated by `resolveReceiptStore`); defaults to `public.command_receipts`. */
  readonly table?: string | undefined;
}

/**
 * Lossless wire codec contract for keyed `withScope` idempotency receipts.
 * Satisfied structurally by `outputShape({ ... })` (`CodecObjectShape`).
 */
export interface ScopeOutputCodec<TValue, TWire = unknown> {
  readonly toWire: (value: TValue) => TWire;
  readonly fromWire: (wire: unknown) => TValue;
}

/** Capture the callable methods before a caller can change the codec between attempts. */
export function bindReceiptCodec<TValue, TWire>(
  codec: ScopeOutputCodec<TValue, TWire>,
): ScopeOutputCodec<TValue, TWire> {
  return Object.freeze({ toWire: codec.toWire.bind(codec), fromWire: codec.fromWire.bind(codec) });
}

export type LockedIdempotency<TOutput> =
  | { readonly hasIdempotency: false }
  | {
      readonly hasIdempotency: true;
      readonly desc: KernelReceiptDescriptor;
      readonly fingerprint: string;
      readonly output: TOutput;
    };

export function assertReceiptIsolation(isolation: TxIsolation, label: string): void {
  if (isolation === "SERIALIZABLE") {
    throw new PgCanonInvariantError(
      "PGCANON_SERIALIZABLE_IDEMPOTENCY_UNSUPPORTED",
      `${label} cannot combine isolation: "SERIALIZABLE" with idempotency receipts`,
      {
        remediation:
          'Use isolation: "READ COMMITTED" for keyed operations. Scope entry freezes a SERIALIZABLE snapshot before the advisory lock, hiding concurrent receipts.',
      },
    );
  }
}

export function isReceiptCollision(
  error: PgDatabaseError,
  store: ResolvedReceiptStore,
  insertingReceipt: boolean,
): boolean {
  if (!insertingReceipt || error.code !== "23505" || error.constraint !== store.uniqueConstraint)
    return false;
  const [schema, table] = store.table.split(".");
  return (
    (error.table === undefined || error.table === table) &&
    (error.schema === undefined || error.schema === schema)
  );
}

/** Called once after successful scope entry. Absence is a decision too. */
export function pinIdempotency<TOutput>(
  scope: AnyScope,
  runtime: ScopeRuntimeContext,
  operation: string,
  idem: IdempotencyDescriptor | undefined,
  store: ResolvedReceiptStore,
  output: TOutput | undefined,
): LockedIdempotency<TOutput> {
  if (idem === undefined) return { hasIdempotency: false };
  if (output === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_IDEMPOTENCY_REQUIRES_OUTPUT",
      `Operation "${operation}" specified idempotency without a canonical output codec shape`,
    );
  }
  const desc = Object.freeze(toReceiptDescriptor(scope, runtime, operation, idem, store));
  return {
    hasIdempotency: true,
    desc,
    fingerprint: computeCommandFingerprint(desc.canonicalInput),
    output,
  };
}

function toReceiptDescriptor(
  scope: AnyScope,
  runtime: ScopeRuntimeContext,
  operation: string,
  idem: IdempotencyDescriptor,
  store: ResolvedReceiptStore,
): KernelReceiptDescriptor {
  if (scope.kind !== "tenant" && scope.kind !== "system") {
    throw new PgCanonInvariantError(
      "PGCANON_RECEIPT_SCOPE",
      `Idempotency receipts require tenant or system scope, got "${scope.kind}"`,
    );
  }
  const tenantId = runtime.tenantId;
  if (tenantId === undefined) {
    throw new PgCanonInvariantError("PGCANON_MISSING_TENANT_ID", "Missing tenantId for receipt");
  }
  if (typeof idem.key !== "string" || idem.key.trim().length === 0) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_RECEIPT_KEY",
      `Idempotency key for "${operation}" must be a non-empty string`,
    );
  }
  assertWellFormedNoNul(
    idem.key,
    "PGCANON_INVALID_RECEIPT_KEY",
    `Idempotency key for "${operation}"`,
  );
  if (idem.scope !== undefined && idem.scope !== "principal" && idem.scope !== "shared") {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_RECEIPT_SCOPE",
      `Idempotency scope for "${operation}" must be "principal" or "shared", got ${JSON.stringify(idem.scope)}`,
    );
  }
  const outcomeSchemaVersion = idem.outcomeSchemaVersion ?? 1;
  if (
    !Number.isInteger(outcomeSchemaVersion) ||
    outcomeSchemaVersion < 1 ||
    outcomeSchemaVersion > 2_147_483_647
  ) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_RECEIPT_VERSION",
      `Idempotency outcomeSchemaVersion for "${operation}" must be a positive 32-bit integer (1..2147483647), got ${String(outcomeSchemaVersion)}`,
    );
  }
  const principalKey =
    idem.scope === "shared"
      ? null
      : scope.kind === "tenant"
        ? `user:${scope.userId}`
        : `actor:${scope.actor}`;
  return {
    tenantId,
    scopeKind: scope.kind,
    principalKey,
    transitionName: operation,
    idempotencyKey: idem.key,
    canonicalInput: idem.canonicalInput,
    outcomeSchemaVersion,
    table: store.table,
  };
}

const UNQUOTED_RECEIPT_SCHEMAS = new Set(["public", "app"]);

function receiptTableSql(desc: KernelReceiptDescriptor): string {
  const { table } = resolveReceiptStoreSpec(
    desc.table !== undefined ? { table: desc.table } : undefined,
  );
  const dot = table.indexOf(".");
  const schema = table.slice(0, dot);
  const name = table.slice(dot + 1);
  const qSchema = UNQUOTED_RECEIPT_SCHEMAS.has(schema) ? schema : quoteDoubleIdent(schema);
  const qName = name === "command_receipts" ? name : quoteDoubleIdent(name);
  return `${qSchema}.${qName}`;
}

export type KernelReceiptLookup<TValue> =
  | { readonly kind: "miss"; readonly fingerprint: string }
  | { readonly kind: "replay"; readonly receiptId: string; readonly value: TValue }
  | { readonly kind: "conflict" }
  | { readonly kind: "contended" };

function assertReceiptDescriptorBoundaries(desc: KernelReceiptDescriptor): void {
  if (typeof desc.idempotencyKey !== "string" || desc.idempotencyKey.trim().length === 0) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_RECEIPT_KEY",
      `Idempotency key for "${desc.transitionName}" must be a non-empty string`,
    );
  }
  assertWellFormedNoNul(
    desc.idempotencyKey,
    "PGCANON_INVALID_RECEIPT_KEY",
    `Idempotency key for "${desc.transitionName}"`,
  );
  if (typeof desc.transitionName !== "string" || desc.transitionName.trim().length === 0) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_OPERATION_NAME",
      "Receipt operation name must be a non-empty string",
    );
  }
  assertWellFormedNoNul(
    desc.transitionName,
    "PGCANON_INVALID_OPERATION_NAME",
    "Receipt operation name",
  );
  if (desc.principalKey !== null) {
    if (typeof desc.principalKey !== "string" || desc.principalKey.trim().length === 0) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_RECEIPT_KEY",
        `Receipt principalKey for "${desc.transitionName}" must be a non-empty string or null`,
      );
    }
    assertWellFormedNoNul(
      desc.principalKey,
      "PGCANON_INVALID_RECEIPT_KEY",
      `Receipt principalKey for "${desc.transitionName}"`,
    );
  }
}

export function receiptAdvisoryKey(desc: KernelReceiptDescriptor): string {
  assertReceiptDescriptorBoundaries(desc);
  return [
    "pgcanon:receipt",
    desc.tenantId,
    desc.scopeKind,
    desc.principalKey ?? "*",
    desc.transitionName,
    desc.idempotencyKey,
  ].join("|");
}

/** Where receipt queries report themselves, so traces and round-trip counts always agree. */
export interface ReceiptQueryObserver {
  readonly operation: string;
  readonly onTrace: ((event: TraceEvent) => void) | undefined;
  readonly onEnvelopeQuery: () => void;
  readonly onBodyQuery: () => void;
}

/** Parameters are always redacted: they carry the idempotency key and the stored outcome. */
async function sendReceiptQuery<TRow>(
  conn: PgConnection,
  observer: ReceiptQueryObserver,
  phase: "envelope" | "body",
  label: string,
  sql: string,
  params: readonly unknown[],
): Promise<PgQueryResult<TRow>> {
  observer.onTrace?.({
    operation: observer.operation,
    label: `${observer.operation}.${label}`,
    sql,
    redactedParams: params.map(() => "[REDACTED]"),
    phase,
  });
  if (phase === "envelope") {
    observer.onEnvelopeQuery();
  } else {
    observer.onBodyQuery();
  }
  return await conn.query<TRow>(sql, params);
}

export async function lockAndLookupReceipt<TValue>(
  conn: PgConnection,
  desc: KernelReceiptDescriptor,
  decodeWire: (wire: unknown) => TValue,
  options: {
    readonly preview: boolean;
    readonly observer: ReceiptQueryObserver;
    /** Optional precomputed fingerprint locked on attempt 0 to stay immutable across retries. */
    readonly precomputedFingerprint?: string | undefined;
  },
): Promise<KernelReceiptLookup<TValue>> {
  const { observer } = options;
  assertReceiptDescriptorBoundaries(desc);
  const fingerprint =
    options.precomputedFingerprint ?? computeCommandFingerprint(desc.canonicalInput);
  const lockKey = receiptAdvisoryKey(desc);
  if (options.preview) {
    const tryRes = await sendReceiptQuery<{ readonly acquired: string }>(
      conn,
      observer,
      "envelope",
      "receipt_try_lock",
      `/* pgcanon:op=receipt.try_advisory_lock */
       SELECT pg_catalog.pg_try_advisory_xact_lock(pg_catalog.hashtextextended($1::text, 0))::text AS acquired`,
      [lockKey],
    );
    const acquired = tryRes.rows[0]?.acquired;
    if (acquired !== "t" && acquired !== "true") {
      return { kind: "contended" };
    }
  } else {
    await sendReceiptQuery(
      conn,
      observer,
      "envelope",
      "receipt_lock",
      `/* pgcanon:op=receipt.advisory_lock */
       SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended($1::text, 0))`,
      [lockKey],
    );
  }

  const existing = await sendReceiptQuery<{
    readonly id: string;
    readonly command_fingerprint: string;
    readonly fingerprint_version: string;
    readonly outcome_schema_version: string;
    readonly outcome_json: string;
  }>(
    conn,
    observer,
    "body",
    "receipt_lookup",
    `/* pgcanon:op=receipt.lookup */
     SELECT
       id::text AS id,
       command_fingerprint,
       fingerprint_version::text AS fingerprint_version,
       outcome_schema_version::text AS outcome_schema_version,
       outcome_json::text AS outcome_json
     FROM ${receiptTableSql(desc)}
     WHERE tenant_id = $1::uuid
       AND scope_kind = $2::text
       AND principal_key IS NOT DISTINCT FROM $3::text
       AND operation = $4::text
       AND idempotency_key = $5::text
     LIMIT 1`,
    [desc.tenantId, desc.scopeKind, desc.principalKey, desc.transitionName, desc.idempotencyKey],
  );

  const row = existing.rows[0];
  if (row === undefined) {
    return { kind: "miss", fingerprint };
  }

  if (
    row.command_fingerprint !== fingerprint ||
    Number.parseInt(row.fingerprint_version, 10) !== CANONICAL_FINGERPRINT_VERSION
  ) {
    return { kind: "conflict" };
  }

  // Fail closed: a receipt written under a different outcome schema cannot be decoded
  // faithfully, and re-executing would double-apply the command.
  const expectedSchemaVersion = desc.outcomeSchemaVersion ?? 1;
  if (Number.parseInt(row.outcome_schema_version, 10) !== expectedSchemaVersion) {
    throw new PgCanonInvariantError(
      "PGCANON_RECEIPT_SCHEMA_MISMATCH",
      `Receipt ${row.id} for "${desc.transitionName}" key ${JSON.stringify(desc.idempotencyKey)} was stored with outcome_schema_version ${row.outcome_schema_version}, expected ${expectedSchemaVersion}`,
      {
        remediation:
          "Migrate stored receipt outcomes or keep the previous outcomeSchemaVersion decoder; never re-execute a keyed command.",
      },
    );
  }

  const wire = JSON.parse(row.outcome_json) as unknown;
  return {
    kind: "replay",
    receiptId: row.id,
    value: decodeWire(wire),
  };
}

/**
 * Serializes a codec wire outcome exactly once into an immutable JSON string so
 * initial execution and receipt persistence decode/store byte-for-byte identical data.
 */
export function serializeReceiptOutcome(wireOutcome: unknown): string {
  const json = JSON.stringify(wireOutcome);
  if (json === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_UNDEFINED_WIRE_OUTPUT",
      "Output codec toWire() produced undefined, which cannot be serialized as JSON for receipts or canonical output",
    );
  }
  return json;
}

export interface InsertedCommandReceipt {
  readonly id: string;
  /** PostgreSQL's own canonical `outcome_json::text` (JSONB key order) for initial/replay parity. */
  readonly outcomeJson: string;
}

export async function insertCommandReceiptWithCanonicalJson(
  conn: PgConnection,
  desc: KernelReceiptDescriptor,
  fingerprint: string,
  outcomeJson: string,
  observer: ReceiptQueryObserver,
): Promise<InsertedCommandReceipt> {
  assertReceiptDescriptorBoundaries(desc);
  const res = await sendReceiptQuery<{ readonly id: string; readonly outcome_json: string }>(
    conn,
    observer,
    "body",
    "receipt_insert",
    `/* pgcanon:op=receipt.insert */
     INSERT INTO ${receiptTableSql(desc)} (
       tenant_id,
       scope_kind,
       principal_key,
       operation,
       idempotency_key,
       command_fingerprint,
       fingerprint_version,
       outcome_schema_version,
       outcome_json
     )
     VALUES (
       $1::uuid,
       $2::text,
       $3::text,
       $4::text,
       $5::text,
       $6::text,
       $7::int,
       $8::int,
       $9::jsonb
     )
     RETURNING id::text AS id, outcome_json::text AS outcome_json`,
    [
      desc.tenantId,
      desc.scopeKind,
      desc.principalKey,
      desc.transitionName,
      desc.idempotencyKey,
      fingerprint,
      CANONICAL_FINGERPRINT_VERSION,
      desc.outcomeSchemaVersion ?? 1,
      outcomeJson,
    ],
  );
  const row = res.rows[0];
  if (row?.id === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_RECEIPT_INSERT_FAILED",
      "INSERT into command_receipts returned zero rows",
    );
  }
  return {
    id: row.id,
    outcomeJson: typeof row.outcome_json === "string" ? row.outcome_json : outcomeJson,
  };
}
