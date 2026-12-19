/**
 * Core invariant: Pure, zero-dependency codec-backed object shape registry
 * powering lossless `Transition` output decoding and `command_receipts`
 * `.toWire()` / `.fromWire()` replay without hand-written DTO mappers.
 */

import { type AnyPgCodec, assertValidCodec, type PgCodec } from "./codecs.js";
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

export type OutputShapeSpec = Readonly<Record<string, AnyPgCodec | AnyOutputFieldSpec>>;

export type OutputValueOf<TSpec extends OutputShapeSpec> = {
  readonly [K in keyof TSpec]: TSpec[K] extends OutputFieldSpec<infer V, unknown, infer N>
    ? N extends true
      ? V | null
      : V
    : TSpec[K] extends PgCodec<infer V, unknown>
      ? V
      : never;
};

export type OutputWireOf<TSpec extends OutputShapeSpec> = {
  readonly [K in keyof TSpec]: TSpec[K] extends OutputFieldSpec<unknown, infer W, infer N>
    ? N extends true
      ? W | null
      : W
    : TSpec[K] extends PgCodec<unknown, infer W>
      ? W
      : never;
};

export interface CodecObjectShape<TSpec extends OutputShapeSpec = OutputShapeSpec> {
  readonly kind: "codecObjectShape";
  readonly fields: TSpec;
  toWire(value: OutputValueOf<TSpec>): OutputWireOf<TSpec>;
  fromWire(wire: unknown): OutputValueOf<TSpec>;
  decodeRow(row: Readonly<Record<string, string | null>>): OutputValueOf<TSpec>;
}

/** Marks an output shape field as nullable (`T | null`). */
export function nullableField<TValue, TWire>(
  codec: PgCodec<TValue, TWire>,
): OutputFieldSpec<TValue, TWire, true> {
  assertValidCodec(codec, "nullableField");
  return Object.freeze({
    kind: "outputField",
    codec,
    nullable: true,
  });
}

function unwrapField(spec: AnyPgCodec | AnyOutputFieldSpec): {
  readonly codec: AnyPgCodec;
  readonly nullable: boolean;
} {
  if ("kind" in spec && spec.kind === "outputField") {
    return { codec: assertValidCodec(spec.codec, "outputShape"), nullable: spec.nullable };
  }
  return { codec: assertValidCodec(spec, "outputShape"), nullable: false };
}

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
