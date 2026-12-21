/**
 * Core invariant: Pure, zero-dependency codec-backed object shape registry
 * powering lossless `Transition` output decoding and `command_receipts`
 * `.toWire()` / `.fromWire()` replay without hand-written DTO mappers.
 */

import {
  type AnyPgCodec,
  assertDenseArray,
  assertValidCodec,
  codecs,
  defineCodec,
  type PgCodec,
} from "./codecs.js";
import { PgCanonInvariantError } from "./errors.js";

export interface OutputFieldSpec<
  TValue = unknown,
  TWire = unknown,
  TNullable extends boolean = false,
> {
  readonly kind: "outputField";
  readonly codec: PgCodec<TValue, TWire>;
  readonly nullable: TNullable;
}

export type AnyOutputFieldSpec = OutputFieldSpec<
  // biome-ignore lint/suspicious/noExplicitAny: covariant field erasure
  any,
  // biome-ignore lint/suspicious/noExplicitAny: covariant wire erasure
  any,
  boolean
>;

export type OutputShapeField = AnyPgCodec | AnyOutputFieldSpec;

export type OutputShapeSpec = Readonly<Record<string, OutputShapeField>> & {
  readonly [key: symbol]: never;
};

/**
 * Compile-time guard forbidding symbol-keyed properties on declarative output
 * shapes while remaining transparent to generic `Record<string, ...>` wrappers.
 */
export type StringKeyedOutputShapeSpec<TSpec extends OutputShapeSpec> = {
  readonly [K in Extract<keyof TSpec, symbol>]: never;
};

type FieldValue<TField> = [TField] extends [undefined]
  ? undefined
  : TField extends OutputFieldSpec<infer V, infer _W, infer N>
    ? N extends true
      ? V | null
      : V
    : TField extends PgCodec<infer V, infer _W>
      ? V
      : TField extends undefined
        ? undefined
        : never;

type FieldWire<TField> = [TField] extends [undefined]
  ? undefined
  : TField extends OutputFieldSpec<infer _V, infer W, infer N>
    ? N extends true
      ? W | null
      : W
    : TField extends PgCodec<infer _V, infer W>
      ? W
      : TField extends undefined
        ? undefined
        : never;

export type OutputValueOf<TSpec extends OutputShapeSpec> = {
  readonly [K in keyof TSpec as K extends string
    ? K
    : K extends number
      ? `${K}`
      : never]: FieldValue<TSpec[K]>;
};

export type OutputWireOf<TSpec extends OutputShapeSpec> = {
  readonly [K in keyof TSpec as K extends string
    ? K
    : K extends number
      ? `${K}`
      : never]: FieldWire<TSpec[K]>;
};

export interface CodecObjectShape<TSpec extends OutputShapeSpec = OutputShapeSpec> {
  readonly kind: "codecObjectShape";
  readonly fields: TSpec;
  readonly toWire: (value: OutputValueOf<TSpec>) => OutputWireOf<TSpec>;
  readonly fromWire: (wire: unknown) => OutputValueOf<TSpec>;
  readonly decodeRow: (row: Readonly<Record<string, string | null>>) => OutputValueOf<TSpec>;
}

/** Backwards-compatible aliases for nested/flat shape types. */
export type CodecShape<TSpec extends OutputShapeSpec = OutputShapeSpec> = CodecObjectShape<TSpec>;
export type CodecShapeValue<TSpec extends OutputShapeSpec> = OutputValueOf<TSpec>;
export type CodecShapeWire<TSpec extends OutputShapeSpec> = OutputWireOf<TSpec>;

/** Marks an output shape field as nullable (`T | null`). */
export function nullableField<TValue, TWire>(
  spec: PgCodec<TValue, TWire> | OutputFieldSpec<TValue, TWire, boolean>,
): OutputFieldSpec<TValue, TWire, true> {
  const codec =
    "kind" in spec && spec.kind === "outputField" ? spec.codec : (spec as PgCodec<TValue, TWire>);
  assertValidCodec(codec, "nullableField");
  return Object.freeze({
    kind: "outputField",
    codec,
    nullable: true,
  });
}

function unwrapField(spec: OutputShapeField): {
  readonly codec: AnyPgCodec;
  readonly nullable: boolean;
} {
  if ("kind" in spec && spec.kind === "outputField") {
    return { codec: assertValidCodec(spec.codec, "outputShape"), nullable: spec.nullable };
  }
  return { codec: assertValidCodec(spec, "outputShape"), nullable: false };
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

interface ValidatedShapeEntry {
  readonly key: string;
  readonly codec: AnyPgCodec;
  readonly nullable: boolean;
}

/**
 * Validates that an output shape specification contains ONLY own enumerable
 * data properties with string keys (rejecting symbol keys, non-enumerable
 * own properties, and getter/setter accessors) and returns both the immutable
 * runtime field list and a frozen snapshot of the accepted spec map.
 */
function defineOwnDataProp(target: Record<string, unknown>, key: string, value: unknown): void {
  Object.defineProperty(target, key, {
    value,
    writable: true,
    enumerable: true,
    configurable: true,
  });
}

/**
 * Reads an own property OR an enumerable property / accessor getter inherited
 * from a custom prototype (e.g. class-instance DTO getters) while stopping
 * strictly before `Object.prototype` and skipping non-enumerable prototype data
 * properties/methods (such as `constructor` and class methods) so built-in or
 * prototype internals never leak as missing fields, while own enumerable
 * `"__proto__"` data keys are preserved.
 */
function readNonObjectProtoProp(record: Readonly<Record<string, unknown>>, key: string): unknown {
  if (Object.hasOwn(record, key)) {
    return record[key];
  }
  let proto: unknown = Object.getPrototypeOf(record);
  while (proto !== null && proto !== Object.prototype) {
    if (Object.hasOwn(proto as object, key)) {
      const desc = Object.getOwnPropertyDescriptor(proto as object, key);
      if (desc !== undefined && (desc.enumerable || typeof desc.get === "function")) {
        return record[key];
      }
      return undefined;
    }
    proto = Object.getPrototypeOf(proto);
  }
  return undefined;
}

/**
 * Strictly extracts all own enumerable data properties from a plain codec/spec
 * map, failing closed on symbol keys, non-enumerable own properties, and
 * getter/setter accessors so TypeScript's inferred key set matches runtime
 * keys 1-to-1 across `outputShape`, `defineQueue`, and `acquireLocks`.
 */
export function extractStrictPlainEntries<TValue>(
  record: Readonly<Record<string, TValue>>,
  caller: string,
  errorCode = "PGCANON_INVALID_OUTPUT_SHAPE",
): readonly (readonly [string, TValue])[] {
  if (!isPlainRecord(record)) {
    throw new PgCanonInvariantError(errorCode, `${caller} expects a plain field-codec map object`);
  }
  const ownSymbols = Object.getOwnPropertySymbols(record);
  if (ownSymbols.length > 0) {
    throw new PgCanonInvariantError(
      errorCode,
      `${caller} does not support symbol-keyed fields (${ownSymbols.map((s) => String(s)).join(", ")}); JSON receipts and SQL projections require enumerable string keys`,
    );
  }
  const entries: (readonly [string, TValue])[] = [];
  for (const key of Object.getOwnPropertyNames(record)) {
    const desc = Object.getOwnPropertyDescriptor(record, key);
    if (desc === undefined) continue;
    if (!desc.enumerable) {
      throw new PgCanonInvariantError(
        errorCode,
        `${caller} field "${key}" must be an enumerable data property`,
      );
    }
    if (desc.get !== undefined || desc.set !== undefined) {
      throw new PgCanonInvariantError(
        errorCode,
        `${caller} field "${key}" must be a plain data property (getter/setter accessors are forbidden)`,
      );
    }
    entries.push([key, desc.value as TValue] as const);
  }
  return entries;
}

function extractValidatedShapeSpec<TSpec extends OutputShapeSpec>(
  fields: TSpec,
  caller: string,
): {
  readonly entries: readonly ValidatedShapeEntry[];
  readonly frozenFields: TSpec;
} {
  const strictEntries = extractStrictPlainEntries(fields, caller, "PGCANON_INVALID_OUTPUT_SHAPE");
  const entries: ValidatedShapeEntry[] = [];
  const snapshot: Record<string, OutputShapeField> = {};
  for (const [key, spec] of strictEntries) {
    entries.push(Object.freeze({ key, ...unwrapField(spec) }));
    defineOwnDataProp(snapshot, key, spec);
  }
  return {
    entries: Object.freeze(entries),
    frozenFields: Object.freeze(snapshot) as TSpec,
  };
}

/**
 * The bare `codecs.jsonb` codec represents a PostgreSQL `jsonb` value whose domain
 * includes JSON `null` (`'null'::jsonb`, distinct from SQL `NULL`).
 */
function allowsJsonNull(codec: AnyPgCodec): boolean {
  return codec === codecs.jsonb;
}

/**
 * Encodes a non-null field value via `codec.toWire` and fails closed if a
 * non-`jsonb` codec returns `null` or `undefined`, which would collide with
 * field-level nullability (or be dropped by `JSON.stringify`) on receipt replay.
 */
function encodeNonNullWire(codec: AnyPgCodec, value: unknown, label: string): unknown {
  const wire = codec.toWire(value);
  if (wire === undefined || (wire === null && !allowsJsonNull(codec))) {
    throw new PgCanonInvariantError(
      "PGCANON_WIRE_NULL_ENCODING",
      `Codec "${codec.name}" returned ${wire === undefined ? "undefined" : "null"} from toWire() for ${label}, which collides with field-level nullability in JSON receipts; return a non-null JSON wire value or use nullableField(...) for SQL NULL`,
    );
  }
  return wire;
}

/**
 * Structured nested codec builders (`shape.object`, `shape.array`, `shape.nullable`).
 * `shape.object` and `shape.array` return registered `jsonb` `PgCodec`s so they
 * compose freely inside `outputShape(...)`, `Transition.output`, and nested fields
 * without breaking flat `{ field: codec }` shapes.
 */
function createObjectShapeCodec<const TSpec extends OutputShapeSpec>(
  fields: TSpec,
): PgCodec<OutputValueOf<TSpec>, OutputWireOf<TSpec>> {
  const { entries } = extractValidatedShapeSpec(fields, "shape.object");

  const toWireObj = (value: OutputValueOf<TSpec>): OutputWireOf<TSpec> => {
    if (!isPlainRecord(value)) {
      throw new PgCanonInvariantError(
        "PGCANON_OUTPUT_OBJECT",
        `Expected object for shape.object, got ${typeof value}`,
      );
    }
    const out: Record<string, unknown> = {};
    for (const { key, codec, nullable } of entries) {
      const v = readNonObjectProtoProp(value, key);
      if (v === undefined || (v === null && !allowsJsonNull(codec))) {
        if (!nullable) {
          throw new PgCanonInvariantError(
            "PGCANON_OUTPUT_NULL",
            `Non-nullable nested field "${key}" received null/undefined`,
          );
        }
        defineOwnDataProp(out, key, null);
      } else {
        defineOwnDataProp(out, key, encodeNonNullWire(codec, v, `nested field "${key}"`));
      }
    }
    return out as OutputWireOf<TSpec>;
  };

  const decodeJsonObj = (raw: unknown, isWire: boolean): OutputValueOf<TSpec> => {
    if (!isPlainRecord(raw)) {
      throw new PgCanonInvariantError(
        isWire ? "PGCANON_WIRE_OBJECT" : "PGCANON_JSON_OBJECT",
        `Expected JSON object for shape.object, got ${typeof raw}`,
      );
    }
    const out: Record<string, unknown> = {};
    for (const { key, codec, nullable } of entries) {
      const v = readNonObjectProtoProp(raw, key);
      if (v === undefined || (v === null && !allowsJsonNull(codec))) {
        if (!nullable) {
          throw new PgCanonInvariantError(
            isWire ? "PGCANON_WIRE_NULL" : "PGCANON_JSON_NULL",
            `Missing required nested field "${key}"`,
          );
        }
        defineOwnDataProp(out, key, null);
      } else {
        defineOwnDataProp(out, key, codec.fromWire(v));
      }
    }
    return out as OutputValueOf<TSpec>;
  };

  return defineCodec<OutputValueOf<TSpec>, OutputWireOf<TSpec>>({
    name: "jsonb",
    pgType: "jsonb",
    sqlExpr: (c) => `${c}::text`,
    sqlJsonExpr: (c) => c,
    decode: (raw) => decodeJsonObj(JSON.parse(raw), false),
    decodeJson: (raw) => decodeJsonObj(raw, false),
    encode: (v) => JSON.stringify(toWireObj(v)),
    toWire: toWireObj,
    fromWire: (w) => decodeJsonObj(w, true),
  });
}

function createArrayShapeCodec<TItem extends OutputShapeField>(
  item: TItem,
): PgCodec<readonly FieldValue<TItem>[], readonly FieldWire<TItem>[]> {
  const { codec, nullable } = unwrapField(item);

  const mapToWire = (values: readonly FieldValue<TItem>[]): readonly FieldWire<TItem>[] => {
    const dense = assertDenseArray(
      values,
      "PGCANON_OUTPUT_ARRAY",
      "PGCANON_OUTPUT_SPARSE_ARRAY",
      "shape.array",
    );
    const out: FieldWire<TItem>[] = new Array<FieldWire<TItem>>(dense.length);
    for (let idx = 0; idx < dense.length; idx += 1) {
      const v = dense[idx];
      if (v === undefined || (v === null && !allowsJsonNull(codec))) {
        if (!nullable) {
          throw new PgCanonInvariantError(
            "PGCANON_OUTPUT_NULL",
            `Non-nullable shape.array element [${idx}] received null/undefined`,
          );
        }
        out[idx] = null as FieldWire<TItem>;
      } else {
        out[idx] = encodeNonNullWire(codec, v, `shape.array[${idx}]`) as FieldWire<TItem>;
      }
    }
    return out;
  };

  const mapFromJson = (raw: unknown, isWire: boolean): readonly FieldValue<TItem>[] => {
    const dense = assertDenseArray(
      raw,
      isWire ? "PGCANON_WIRE_ARRAY" : "PGCANON_JSON_ARRAY",
      isWire ? "PGCANON_WIRE_SPARSE_ARRAY" : "PGCANON_JSON_SPARSE_ARRAY",
      "shape.array",
    );
    const out: FieldValue<TItem>[] = new Array<FieldValue<TItem>>(dense.length);
    for (let idx = 0; idx < dense.length; idx += 1) {
      const v: unknown = dense[idx];
      if (v === undefined || (v === null && !allowsJsonNull(codec))) {
        if (!nullable) {
          throw new PgCanonInvariantError(
            isWire ? "PGCANON_WIRE_NULL" : "PGCANON_JSON_NULL",
            `Non-nullable shape.array element [${idx}] received null/undefined`,
          );
        }
        out[idx] = null as FieldValue<TItem>;
      } else {
        out[idx] = codec.fromWire(v) as FieldValue<TItem>;
      }
    }
    return out;
  };

  return defineCodec<readonly FieldValue<TItem>[], readonly FieldWire<TItem>[]>({
    name: "jsonb",
    pgType: "jsonb",
    sqlExpr: (c) => `${c}::text`,
    sqlJsonExpr: (c) => c,
    decode: (raw) => mapFromJson(JSON.parse(raw), false),
    decodeJson: (raw) => mapFromJson(raw, false),
    encode: (v) => JSON.stringify(mapToWire(v)),
    toWire: mapToWire,
    fromWire: (w) => mapFromJson(w, true),
  });
}

export const shape = Object.freeze({
  object: createObjectShapeCodec,
  array: createArrayShapeCodec,
  nullable: nullableField,
});

/**
 * Declares a codec-backed output shape for a `Transition` (validating all field
 * codecs up front and deriving lossless `toWire`, `fromWire`, and `decodeRow`).
 */
export function outputShape<const TSpec extends OutputShapeSpec>(
  fields: TSpec,
): CodecObjectShape<TSpec> {
  const { entries, frozenFields } = extractValidatedShapeSpec(fields, "outputShape");

  return Object.freeze({
    kind: "codecObjectShape",
    fields: frozenFields,

    toWire(value: OutputValueOf<TSpec>): OutputWireOf<TSpec> {
      const rec = value as Record<string, unknown>;
      const out: Record<string, unknown> = {};
      for (const { key, codec, nullable } of entries) {
        const v = readNonObjectProtoProp(rec, key);
        if (v === undefined || (v === null && !allowsJsonNull(codec))) {
          if (!nullable) {
            throw new PgCanonInvariantError(
              "PGCANON_OUTPUT_NULL",
              `Non-nullable output field "${key}" received null/undefined`,
            );
          }
          defineOwnDataProp(out, key, null);
        } else {
          defineOwnDataProp(out, key, encodeNonNullWire(codec, v, `output field "${key}"`));
        }
      }
      return out as OutputWireOf<TSpec>;
    },

    fromWire(wire: unknown): OutputValueOf<TSpec> {
      if (typeof wire !== "object" || wire === null || Array.isArray(wire)) {
        throw new PgCanonInvariantError(
          "PGCANON_WIRE_OBJECT",
          `Expected JSON object for transition output replay, got ${typeof wire}`,
        );
      }
      const rec = wire as Record<string, unknown>;
      const out: Record<string, unknown> = {};
      for (const { key, codec, nullable } of entries) {
        const w = readNonObjectProtoProp(rec, key);
        if (w === undefined || (w === null && !allowsJsonNull(codec))) {
          if (!nullable) {
            throw new PgCanonInvariantError(
              "PGCANON_WIRE_NULL",
              `Missing required wire field "${key}" in receipt replay`,
            );
          }
          defineOwnDataProp(out, key, null);
        } else {
          defineOwnDataProp(out, key, codec.fromWire(w));
        }
      }
      return out as OutputValueOf<TSpec>;
    },

    decodeRow(row: Readonly<Record<string, string | null>>): OutputValueOf<TSpec> {
      const out: Record<string, unknown> = {};
      for (const { key, codec, nullable } of entries) {
        const raw = readNonObjectProtoProp(row, key) as string | null | undefined;
        if (raw === null || raw === undefined) {
          if (!nullable) {
            throw new PgCanonInvariantError(
              "PGCANON_ROW_NULL",
              `Non-nullable output column "${key}" returned NULL from PostgreSQL`,
            );
          }
          defineOwnDataProp(out, key, null);
        } else {
          defineOwnDataProp(out, key, codec.decode(raw));
        }
      }
      return out as OutputValueOf<TSpec>;
    },
  });
}
