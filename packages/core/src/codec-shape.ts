/**
 * Core invariant: Pure, zero-dependency codec-backed object shape registry
 * powering lossless `Transition` output decoding and `command_receipts`
 * `.toWire()` / `.fromWire()` replay without hand-written DTO mappers.
 */

import { type AnyPgCodec, assertValidCodec, defineCodec, type PgCodec } from "./codecs.js";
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

export type OutputShapeSpec = Readonly<Record<string, OutputShapeField>>;

type FieldValue<TField> =
  TField extends OutputFieldSpec<infer V, unknown, infer N>
    ? N extends true
      ? V | null
      : V
    : TField extends PgCodec<infer V, unknown>
      ? V
      : never;

type FieldWire<TField> =
  TField extends OutputFieldSpec<unknown, infer W, infer N>
    ? N extends true
      ? W | null
      : W
    : TField extends PgCodec<unknown, infer W>
      ? W
      : never;

export type OutputValueOf<TSpec extends OutputShapeSpec> = {
  readonly [K in keyof TSpec]: FieldValue<TSpec[K]>;
};

export type OutputWireOf<TSpec extends OutputShapeSpec> = {
  readonly [K in keyof TSpec]: FieldWire<TSpec[K]>;
};

export interface CodecObjectShape<TSpec extends OutputShapeSpec = OutputShapeSpec> {
  readonly kind: "codecObjectShape";
  readonly fields: TSpec;
  toWire(value: OutputValueOf<TSpec>): OutputWireOf<TSpec>;
  fromWire(wire: unknown): OutputValueOf<TSpec>;
  decodeRow(row: Readonly<Record<string, string | null>>): OutputValueOf<TSpec>;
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

/**
 * Structured nested codec builders (`shape.object`, `shape.array`, `shape.nullable`).
 * `shape.object` and `shape.array` return registered `jsonb` `PgCodec`s so they
 * compose freely inside `outputShape(...)`, `Transition.output`, and nested fields
 * without breaking flat `{ field: codec }` shapes.
 */
function createObjectShapeCodec<const TSpec extends OutputShapeSpec>(
  fields: TSpec,
): PgCodec<OutputValueOf<TSpec>, OutputWireOf<TSpec>> {
  const entries = Object.entries(fields).map(([key, spec]) => ({
    key,
    ...unwrapField(spec),
  }));

  const toWireObj = (value: OutputValueOf<TSpec>): OutputWireOf<TSpec> => {
    if (!isPlainRecord(value)) {
      throw new PgCanonInvariantError(
        "PGCANON_OUTPUT_OBJECT",
        `Expected object for shape.object, got ${typeof value}`,
      );
    }
    const out: Record<string, unknown> = {};
    for (const { key, codec, nullable } of entries) {
      const v = value[key];
      if (v === null || v === undefined) {
        if (!nullable) {
          throw new PgCanonInvariantError(
            "PGCANON_OUTPUT_NULL",
            `Non-nullable nested field "${key}" received null/undefined`,
          );
        }
        out[key] = null;
      } else {
        out[key] = codec.toWire(v);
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
      const v = raw[key];
      if (v === null || v === undefined) {
        if (!nullable) {
          throw new PgCanonInvariantError(
            isWire ? "PGCANON_WIRE_NULL" : "PGCANON_JSON_NULL",
            `Missing required nested field "${key}"`,
          );
        }
        out[key] = null;
      } else {
        out[key] = isWire ? codec.fromWire(v) : codec.decodeJson(v);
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
    if (!Array.isArray(values)) {
      throw new PgCanonInvariantError(
        "PGCANON_OUTPUT_ARRAY",
        `Expected array for shape.array, got ${typeof values}`,
      );
    }
    const out: FieldWire<TItem>[] = new Array<FieldWire<TItem>>(values.length);
    for (let idx = 0; idx < values.length; idx += 1) {
      if (!Object.hasOwn(values, idx)) {
        throw new PgCanonInvariantError(
          "PGCANON_OUTPUT_SPARSE_ARRAY",
          `Sparse array hole at shape.array[${idx}] is forbidden`,
        );
      }
      const v = values[idx];
      if (v === null || v === undefined) {
        if (!nullable) {
          throw new PgCanonInvariantError(
            "PGCANON_OUTPUT_NULL",
            `Non-nullable shape.array element [${idx}] received null/undefined`,
          );
        }
        out[idx] = null as FieldWire<TItem>;
      } else {
        out[idx] = codec.toWire(v) as FieldWire<TItem>;
      }
    }
    return out;
  };

  const mapFromJson = (raw: unknown, isWire: boolean): readonly FieldValue<TItem>[] => {
    if (!Array.isArray(raw)) {
      throw new PgCanonInvariantError(
        isWire ? "PGCANON_WIRE_ARRAY" : "PGCANON_JSON_ARRAY",
        `Expected JSON array for shape.array, got ${typeof raw}`,
      );
    }
    const out: FieldValue<TItem>[] = new Array<FieldValue<TItem>>(raw.length);
    for (let idx = 0; idx < raw.length; idx += 1) {
      if (!Object.hasOwn(raw, idx)) {
        throw new PgCanonInvariantError(
          isWire ? "PGCANON_WIRE_SPARSE_ARRAY" : "PGCANON_JSON_SPARSE_ARRAY",
          `Sparse array hole at shape.array[${idx}] is forbidden`,
        );
      }
      const v: unknown = raw[idx];
      if (v === null || v === undefined) {
        if (!nullable) {
          throw new PgCanonInvariantError(
            isWire ? "PGCANON_WIRE_NULL" : "PGCANON_JSON_NULL",
            `Non-nullable shape.array element [${idx}] received null/undefined`,
          );
        }
        out[idx] = null as FieldValue<TItem>;
      } else {
        out[idx] = (isWire ? codec.fromWire(v) : codec.decodeJson(v)) as FieldValue<TItem>;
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
  const entries = Object.entries(fields).map(([key, spec]) => ({
    key,
    ...unwrapField(spec),
  }));

  return Object.freeze({
    kind: "codecObjectShape",
    fields,

    toWire(value: OutputValueOf<TSpec>): OutputWireOf<TSpec> {
      const rec = value as Record<string, unknown>;
      const out: Record<string, unknown> = {};
      for (const { key, codec, nullable } of entries) {
        const v = rec[key];
        if (v === null || v === undefined) {
          if (!nullable) {
            throw new PgCanonInvariantError(
              "PGCANON_OUTPUT_NULL",
              `Non-nullable output field "${key}" received null/undefined`,
            );
          }
          out[key] = null;
        } else {
          out[key] = codec.toWire(v);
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
        const w = rec[key];
        if (w === null || w === undefined) {
          if (!nullable) {
            throw new PgCanonInvariantError(
              "PGCANON_WIRE_NULL",
              `Missing required wire field "${key}" in receipt replay`,
            );
          }
          out[key] = null;
        } else {
          out[key] = codec.fromWire(w);
        }
      }
      return out as OutputValueOf<TSpec>;
    },

    decodeRow(row: Readonly<Record<string, string | null>>): OutputValueOf<TSpec> {
      const out: Record<string, unknown> = {};
      for (const { key, codec, nullable } of entries) {
        const raw = row[key];
        if (raw === null || raw === undefined) {
          if (!nullable) {
            throw new PgCanonInvariantError(
              "PGCANON_ROW_NULL",
              `Non-nullable output column "${key}" returned NULL from PostgreSQL`,
            );
          }
          out[key] = null;
        } else {
          out[key] = codec.decode(raw);
        }
      }
      return out as OutputValueOf<TSpec>;
    },
  });
}
