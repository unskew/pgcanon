/**
 * Core invariant: Pure handling of audit findings the user has accepted. An acceptance names
 * one finding on one object, up to one severity, and says why. It never hides a finding that
 * got worse, and one that matches nothing is reported, so a list cannot go stale unnoticed.
 */

import { PgCanonInvariantError, type VerifyDiagnostic, type VerifySeverity } from "@pgcanon/core";

export interface AuditAcceptance {
  /** The finding's code, such as `"AUDIT_RLS_DISABLED"`. */
  readonly code: string;
  /** The finding's object, exactly as the report writes it, such as `"public.countries"`. */
  readonly object: string;
  /** The worst severity accepted: `"warning"` does not cover the finding once it is an error. */
  readonly severity: VerifySeverity;
  /** Why this is acceptable. */
  readonly reason: string;
}

export interface AcceptedAuditFinding extends VerifyDiagnostic {
  readonly reason: string;
}

const FIELDS: readonly string[] = ["code", "object", "severity", "reason"];

/**
 * One code covers every way a secret table's custody can break, so accepting one of them
 * would hide the next.
 */
const NEVER_ACCEPTED: ReadonlySet<string> = new Set(["AUDIT_PGCANON_SECRET_TABLE"]);

const identity = (f: { readonly code: string; readonly object: string }): string =>
  JSON.stringify([f.code, f.object]);

function invalid(position: number, problem: string): PgCanonInvariantError {
  return new PgCanonInvariantError(
    "PGCANON_AUDIT_INVALID_ACCEPTANCE",
    `Accepted finding ${position + 1} ${problem}`,
  );
}

/** Checks a list of acceptances from a caller or a JSON file. */
export function parseAcceptances(value: unknown): readonly AuditAcceptance[] {
  if (!Array.isArray(value)) {
    throw new PgCanonInvariantError(
      "PGCANON_AUDIT_INVALID_ACCEPTANCE",
      'Accepted findings must be a list of { "code", "object", "severity", "reason" }',
    );
  }
  const seen = new Set<string>();
  return value.map((entry: unknown, i): AuditAcceptance => {
    if (typeof entry !== "object" || entry === null || Array.isArray(entry)) {
      throw invalid(i, "is not an object");
    }
    const unknown = Object.keys(entry).filter((key) => !FIELDS.includes(key));
    if (unknown.length > 0) throw invalid(i, `has unknown field(s) ${JSON.stringify(unknown)}`);
    const fields = entry as Readonly<Record<string, unknown>>;
    const text = (field: string): string => {
      const raw = fields[field];
      if (typeof raw !== "string" || raw.trim() === "") {
        throw invalid(i, `needs a non-empty "${field}"`);
      }
      return raw;
    };
    const code = text("code");
    const object = text("object");
    const severity = text("severity");
    const reason = text("reason");
    if (severity !== "error" && severity !== "warning") {
      throw invalid(i, `has severity ${JSON.stringify(severity)}; expected "error" or "warning"`);
    }
    if (NEVER_ACCEPTED.has(code)) throw invalid(i, `names ${code}, which cannot be accepted`);
    const key = identity({ code, object });
    if (seen.has(key)) throw invalid(i, `repeats ${code} on ${JSON.stringify(object)}`);
    seen.add(key);
    return { code, object, severity, reason };
  });
}

/** Splits findings into those that still count and those `acceptances` cover. */
export function applyAcceptances(
  findings: readonly VerifyDiagnostic[],
  acceptances: readonly AuditAcceptance[],
): {
  readonly open: readonly VerifyDiagnostic[];
  readonly accepted: readonly AcceptedAuditFinding[];
} {
  const byIdentity = new Map(acceptances.map((a) => [identity(a), a]));
  const open: VerifyDiagnostic[] = [];
  const accepted: AcceptedAuditFinding[] = [];
  const used = new Set<AuditAcceptance>();
  const outgrown = new Set<AuditAcceptance>();
  for (const finding of findings) {
    const acceptance = byIdentity.get(identity(finding));
    if (acceptance === undefined) {
      open.push(finding);
    } else if (finding.severity === "error" && acceptance.severity === "warning") {
      outgrown.add(acceptance);
      open.push(finding);
    } else {
      used.add(acceptance);
      accepted.push({ ...finding, reason: acceptance.reason });
    }
  }
  for (const acceptance of acceptances) {
    const { code, object } = acceptance;
    if (outgrown.has(acceptance)) {
      open.push({
        severity: "warning",
        category: "integrity",
        code: "AUDIT_ACCEPTANCE_OUTGROWN",
        object,
        message: `${code} on "${object}" was accepted as a warning and is an error now, so it counts again.`,
        remediationSql: `-- Fix ${code}, or review it again and accept it with severity "error".`,
      });
    } else if (!used.has(acceptance)) {
      open.push({
        severity: "warning",
        category: "integrity",
        code: "AUDIT_ACCEPTANCE_UNUSED",
        object,
        message: `${code} on "${object}" is accepted, but the audit did not find it.`,
        remediationSql:
          "-- Remove this entry if the finding is fixed; otherwise copy its code and object from the report.",
      });
    }
  }
  return { open, accepted };
}
