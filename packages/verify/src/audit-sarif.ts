/**
 * Core invariant: Pure OASIS SARIF 2.1.0 rendering of an `AuditReport`, with the location and
 * fingerprint that GitHub code scanning needs to show a result and to recognise it next time.
 */

import { sha256Hex } from "@pgcanon/core/internal";
import type { AuditReport } from "./audit-rules.js";
import { displayText } from "./catalog-types.js";

/**
 * Formats an `AuditReport` as an OASIS SARIF 2.1.0 document suitable for
 * GitHub Code Scanning and CI security gates. A database object has no source file, so each
 * result points at line 1 of `database/<object>`, a path that need not exist. Accepted findings
 * are listed in the run's properties and not as results with `suppressions`, which GitHub does
 * not document support for: it would show them as open alerts.
 */
export function formatAuditSarif(
  report: AuditReport,
  toolVersion: string,
): Record<string, unknown> {
  const rules = [...new Map(report.diagnostics.map((d) => [d.code, d])).values()]
    .sort((a, b) => (a.code < b.code ? -1 : 1))
    .map((d) => ({
      id: d.code,
      name: d.code,
      shortDescription: { text: `PostgreSQL ${d.category} check ${d.code}` },
      defaultConfiguration: { level: d.severity },
      properties: { tags: ["postgresql", d.category, report.preset] },
    }));

  const occurrences = new Map<string, number>();
  const results = report.diagnostics.map((d) => {
    const identity = JSON.stringify([d.code, d.object]);
    const occurrence = (occurrences.get(identity) ?? 0) + 1;
    occurrences.set(identity, occurrence);
    return {
      ruleId: d.code,
      level: d.severity,
      message: { text: `${displayText(d.message)}\nRemediation SQL: ${d.remediationSql}` },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: `database/${encodeURIComponent(d.object)}` },
            region: { startLine: 1 },
          },
          logicalLocations: [{ name: d.object, fullyQualifiedName: d.object, kind: "member" }],
        },
      ],
      partialFingerprints: {
        primaryLocationLineHash: `${sha256Hex(identity).slice(0, 16)}:${occurrence}`,
      },
      properties: {
        category: d.category,
        object: d.object,
        remediationSql: d.remediationSql,
        preset: report.preset,
      },
    };
  });

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "pgcanon",
            version: toolVersion,
            informationUri: "https://github.com/unskew/pgcanon",
            rules,
          },
        },
        invocations: [
          {
            executionSuccessful: true,
            properties: {
              preset: report.preset,
              failOn: report.failOn,
              database: report.database ?? null,
              serverVersionNum: report.serverVersionNum,
              inspectedRoles: report.inspectedRoles,
              summary: report.summary,
              accepted: report.accepted,
            },
          },
        ],
        results,
      },
    ],
  };
}
