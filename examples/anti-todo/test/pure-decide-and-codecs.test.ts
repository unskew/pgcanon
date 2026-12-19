/**
 * Core invariant: Sub-millisecond zero-DB unit tests for pure canonical JSON,
 * fixed-4 half-even rounding, and W3/W4/W6 deterministic `decide()` functions.
 */

import {
  assertCanonicalPgInstant,
  canonicalJsonStringify,
  isPgCanonInvariantError,
  parsePgBigInt,
} from "@pgcanon/kernel";
import { describe, expect, it } from "vitest";
import {
  decideCreditAdjustment,
  decideEditDraftProposal,
  decideLedgerTransaction,
  roundLineTotalMinor,
} from "../src/index.js";

describe("Pure Unit — Canonical JSON, Codecs & decide() (<1ms, zero DB)", () => {
  it("serializes canonical JSON deterministically and fails closed on invalid inputs", () => {
    // Sorted object keys, undefined omitted, -0 normalized, bigint explicitly tagged.
    const a = canonicalJsonStringify({
      b: 2,
      a: 9007199254740993n,
      omitted: undefined,
      z: -0,
    });
    const b = canonicalJsonStringify({
      z: 0,
      a: 9007199254740993n,
      b: 2,
    });
    expect(a).toBe(b);
    expect(a).toBe('{"a":{"$pgcanon_bigint":"9007199254740993"},"b":2,"z":0}');
    // bigint 1n never collides with string "1".
    expect(canonicalJsonStringify(1n)).not.toBe(canonicalJsonStringify("1"));

    // Rejects undefined in arrays and non-finite numbers.
    expect(() => canonicalJsonStringify([1, undefined, 2])).toThrow();
    expect(() => canonicalJsonStringify(Number.NaN)).toThrow();
    expect(() => canonicalJsonStringify(Number.POSITIVE_INFINITY)).toThrow();

    expect(assertCanonicalPgInstant("2026-12-19T10:15:30.123456Z")).toBe(
      "2026-12-19T10:15:30.123456Z",
    );
    expect(() => assertCanonicalPgInstant("2026-12-19 10:15:30+00")).toThrow();
    expect(parsePgBigInt("9007199254740993")).toBe(9007199254740993n);
    try {
      parsePgBigInt("12.34");
      expect.unreachable("should throw");
    } catch (err) {
      expect(isPgCanonInvariantError(err) && err.code === "PGCANON_INVALID_BIGINT").toBe(true);
    }
  });

  it("rounds fixed-4 line totals with exact half-even bigint arithmetic", () => {
    // 2.5000 * 1 = 2.5 -> banker's round to even -> 2
    expect(roundLineTotalMinor(25_000n, 1n)).toBe(2n);
    // 3.5000 * 1 = 3.5 -> banker's round to even -> 4
    expect(roundLineTotalMinor(35_000n, 1n)).toBe(4n);
    // 1.0000 * (2^53 + 1) stays exact!
    expect(roundLineTotalMinor(10_000n, 9007199254740993n)).toBe(9007199254740993n);
    // 1.3333 * 100 = 133.33 -> 133; 1.6667 * 100 = 166.67 -> 167
    expect(roundLineTotalMinor(13_333n, 100n)).toBe(133n);
    expect(roundLineTotalMinor(16_667n, 100n)).toBe(167n);
  });

  it("evaluates W3 decideLedgerTransaction deterministically without DB", () => {
    let seq = 0;
    const newId = (): string => `00000000-0000-7000-8000-${String(++seq).padStart(12, "0")}`;
    const accounts = [
      { id: "acc-cash", currency: "USD", archivedAt: null },
      { id: "acc-rev", currency: "USD", archivedAt: null },
      { id: "acc-arch", currency: "USD", archivedAt: "2026-01-01T00:00:00.000000Z" },
    ];

    const ok = decideLedgerTransaction({
      accounts,
      legs: [
        { accountId: "acc-cash", amountMinor: 9007199254740993n, currency: "USD" },
        { accountId: "acc-rev", amountMinor: -9007199254740993n, currency: "USD" },
      ],
      newId,
    });
    expect(ok.ok).toBe(true);
    if (ok.ok) {
      expect(ok.totalDebitMinor).toBe(9007199254740993n);
      expect(ok.entries).toHaveLength(2);
    }

    const unbalanced = decideLedgerTransaction({
      accounts,
      legs: [
        { accountId: "acc-cash", amountMinor: 500n, currency: "USD" },
        { accountId: "acc-rev", amountMinor: -400n, currency: "USD" },
      ],
      newId,
    });
    expect(unbalanced).toMatchObject({ ok: false, guard: "unbalanced" });

    const archived = decideLedgerTransaction({
      accounts,
      legs: [
        { accountId: "acc-arch", amountMinor: 100n, currency: "USD" },
        { accountId: "acc-rev", amountMinor: -100n, currency: "USD" },
      ],
      newId,
    });
    expect(archived).toMatchObject({ ok: false, guard: "accountArchived" });
  });

  it("evaluates W4 decideCreditAdjustment and W6 decideEditDraftProposal deterministically", () => {
    const capFail = decideCreditAdjustment({
      proposal: { id: "p1", status: "sent", totalMinor: 10_000n, creditedMinor: 6_000n },
      amountMinor: 5_000n,
      supersedesId: null,
      superseded: null,
    });
    expect(capFail).toMatchObject({ ok: false, guard: "exceedsProposalTotal" });

    const supersedeOk = decideCreditAdjustment({
      proposal: { id: "p1", status: "draft", totalMinor: 10_000n, creditedMinor: 6_000n },
      amountMinor: 9_000n,
      supersedesId: "c1",
      superseded: { id: "c1", amountMinor: 6_000n, alreadySuperseded: false },
    });
    expect(supersedeOk).toEqual({ ok: true, deltaMinor: 3_000n, creditedMinorAfter: 9_000n });

    // W6: stale version, foreign line id, undefined omit vs null clear.
    const baseProposal = {
      id: "p1",
      customerCode: "CUST-1",
      title: "Original",
      notes: "Keep me",
      status: "draft" as const,
      version: 3,
      totalMinor: 10_000n,
      creditedMinor: 4_000n,
      existingLineIds: ["line-1"],
    };

    expect(decideEditDraftProposal({ proposal: baseProposal, expectedVersion: 2 })).toEqual({
      kind: "stale",
      expected: 2,
      current: 3,
    });

    const foreignLine = decideEditDraftProposal({
      proposal: baseProposal,
      expectedVersion: 3,
      lines: [
        {
          id: "line-foreign",
          position: 1,
          description: "Injected",
          qtyFixed4: 10_000n,
          unitPriceMinor: 5_000n,
        },
      ],
    });
    expect(foreignLine.kind).toBe("invalid");

    const preserveNotes = decideEditDraftProposal({
      proposal: baseProposal,
      expectedVersion: 3,
      title: "Updated",
    });
    expect(preserveNotes).toMatchObject({ kind: "apply", title: "Updated", notes: "Keep me" });

    const clearNotes = decideEditDraftProposal({
      proposal: baseProposal,
      expectedVersion: 3,
      notes: null,
    });
    expect(clearNotes).toMatchObject({ kind: "apply", title: "Original", notes: null });
  });
});
