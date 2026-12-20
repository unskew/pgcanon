/**
 * Core invariant: Unified lossless codec row/JSON/wire decoding (with fail-closed
 * non-null assertions across static non-null columns and present outer-join groups)
 * shared by both `lateral` and `batched` projection compilers.
 */

import type { AnyPgCodec } from "@pgcanon/core";
import { PgCanonInvariantError } from "@pgcanon/core";
import type { ExprNode } from "./ast.js";
import type { SelectFieldNode, SelectShape } from "./types/projection-types.js";

/** True only when the expression provably never yields SQL NULL (masks & outer joins excluded). */
function isStaticallyNonNull(node: ExprNode): boolean {
  switch (node.kind) {
    case "col":
      return !node.nullable && node.allowedRoles === undefined;
    case "collate":
      return isStaticallyNonNull(node.target);
    case "coalesce":
      return isStaticallyNonNull(node.target) || isStaticallyNonNull(node.fallback);
    case "param":
    case "literal":
      return node.value !== null;
    case "now":
      return true;
    case "agg":
      return node.fn === "count";
    default:
      return false;
  }
}

/** Inside a present presence-group, LEFT-joined refs whose declared column is NOT NULL must be non-null. */
function isOuterJoinBaseNonNull(node: ExprNode): boolean {
  if (node.kind === "col") {
    return (
      node.outerJoined === true && node.columnNullable === false && node.allowedRoles === undefined
    );
  }
  if (node.kind === "collate") return isOuterJoinBaseNonNull(node.target);
  return false;
}

function assertNullAllowed(node: ExprNode, presentGroup: boolean): void {
  if (isStaticallyNonNull(node) || (presentGroup && isOuterJoinBaseNonNull(node))) {
    const where = node.kind === "col" ? ` (${node.tableName}.${node.columnName})` : "";
    throw new PgCanonInvariantError(
      "PGCANON_UNEXPECTED_NULL",
      `Projected non-nullable ${node.kind} expression${where} decoded SQL NULL`,
    );
  }
}

export function decodeExprTopLevel(
  node: ExprNode,
  raw: string | null,
  presentGroup = false,
): unknown {
  if (raw === null) {
    assertNullAllowed(node, presentGroup);
    return null;
  }
  return node.codec.decode(raw);
}

export function decodeExprJson(node: ExprNode, raw: unknown, presentGroup = false): unknown {
  if (raw === null || raw === undefined) {
    assertNullAllowed(node, presentGroup);
    return null;
  }
  return node.codec.decodeJson(raw);
}

/** True for a `group(presenceExpr, {...})` whose non-null JSON object marks a present joined row. */
export function isPresenceGroup(field: SelectFieldNode): boolean {
  return field.kind === "group" && field.presenceExpr !== null;
}

export function encodeShapeToWire(shape: SelectShape, value: unknown): unknown {
  if (value === null || value === undefined) return null;
  const record = value as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  for (const [key, field] of Object.entries(shape)) {
    const fieldVal = record[key];
    if (field.kind === "many") {
      const items = (fieldVal ?? []) as readonly unknown[];
      out[key] = items.map((item) => encodeShapeToWire(field.fields, item));
    } else if (field.kind === "group" || field.kind === "one") {
      out[key] = fieldVal === null ? null : encodeShapeToWire(field.fields, fieldVal);
    } else {
      const codec = field.codec as AnyPgCodec;
      out[key] = fieldVal === null || fieldVal === undefined ? null : codec.toWire(fieldVal);
    }
  }
  return out;
}

export function decodeShapeFromWire(
  shape: SelectShape,
  wire: unknown,
  presentGroup = false,
): unknown {
  if (wire === null || wire === undefined) return null;
  if (typeof wire !== "object" || Array.isArray(wire)) {
    throw new PgCanonInvariantError(
      "PGCANON_WIRE_OBJECT",
      `Expected wire object matching projection shape, got ${typeof wire}`,
    );
  }
  const record = wire as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  for (const [key, field] of Object.entries(shape)) {
    const rawVal = record[key];
    if (field.kind === "many") {
      if (!Array.isArray(rawVal)) {
        throw new PgCanonInvariantError(
          "PGCANON_WIRE_ARRAY",
          `Expected wire array for field "${key}"`,
        );
      }
      out[key] = rawVal.map((item, idx) => {
        if (item === null || typeof item !== "object" || Array.isArray(item)) {
          throw new PgCanonInvariantError(
            "PGCANON_WIRE_NULL_ROW",
            `Expected non-null wire row object at index ${idx} for field "${key}"`,
          );
        }
        return decodeShapeFromWire(field.fields, item);
      });
    } else if (field.kind === "group" || field.kind === "one") {
      out[key] =
        rawVal === null || rawVal === undefined
          ? null
          : decodeShapeFromWire(field.fields, rawVal, isPresenceGroup(field));
    } else if (rawVal === null || rawVal === undefined) {
      assertNullAllowed(field, presentGroup);
      out[key] = null;
    } else {
      out[key] = field.codec.fromWire(rawVal);
    }
  }
  return out;
}
