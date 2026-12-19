/**
 * Core invariant: Zero-dependency type-only Standard Schema v1 protocol plus
 * a tiny runtime adapter so consumers can pass Zod, Valibot, ArkType, or any
 * Standard Schema validator into `defineProjection` / `defineTransition` without
 * coupling `@pgcanon/kernel` to any validation library.
 */

import type { ValidationIssue } from "../types.js";

export interface StandardSchemaIssue {
  readonly message: string;
  readonly path?: readonly (PropertyKey | { readonly key: PropertyKey })[] | undefined;
}

export type StandardSchemaResult<TOutput> =
  | { readonly value: TOutput; readonly issues?: undefined }
  | { readonly issues: readonly StandardSchemaIssue[] };

export interface StandardSchemaV1<TInput = unknown, TOutput = TInput> {
  readonly "~standard": {
    readonly version: 1;
    readonly vendor: string;
    readonly validate: (
      value: unknown,
    ) => StandardSchemaResult<TOutput> | Promise<StandardSchemaResult<TOutput>>;
    readonly types?: {
      readonly input: TInput;
      readonly output: TOutput;
    };
  };
}

export type InferStandardInput<TSchema> =
  TSchema extends StandardSchemaV1<infer TIn, unknown> ? TIn : unknown;

export type InferStandardOutput<TSchema> =
  TSchema extends StandardSchemaV1<unknown, infer TOut> ? TOut : unknown;

function normalizeIssuePath(
  path: readonly (PropertyKey | { readonly key: PropertyKey })[] | undefined,
): readonly (string | number)[] {
  if (path === undefined) return [];
  return path.map((seg) => {
    const raw = typeof seg === "object" && seg !== null && "key" in seg ? seg.key : seg;
    return typeof raw === "number" ? raw : String(raw);
  });
}

export async function validateStandardSchema<TOutput>(
  schema: StandardSchemaV1<unknown, TOutput>,
  input: unknown,
): Promise<
  | { readonly ok: true; readonly value: TOutput }
  | { readonly ok: false; readonly issues: readonly ValidationIssue[] }
> {
  const result = await schema["~standard"].validate(input);
  if (result.issues !== undefined && result.issues.length > 0) {
    return {
      ok: false,
      issues: result.issues.map((issue) => ({
        path: normalizeIssuePath(issue.path),
        message: issue.message,
      })),
    };
  }
  return { ok: true, value: (result as { readonly value: TOutput }).value };
}
