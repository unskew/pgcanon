/**
 * Core invariant: Unit tests for the ADR-008 non-UUID scope-ID design spike
 * (`defineScopeIdProfile`, `canonicalizeScopeId`, `encodeScopeProofField`),
 * verifying strict `uuid` parity with `canonicalizeIdentityArg`, fail-closed
 * `text` validation (including prefixed ULID and prefixed hex IDs),
 * lossless signed PG `int8` bounds, and injective UTF-8 byte-length framing.
 */

import { describe, expect, it } from "vitest";
import {
  canonicalizeScopeId,
  DEFAULT_MAX_TEXT_SCOPE_ID_BYTES,
  DEFAULT_SCOPE_ID_PROFILE,
  defineScopeIdProfile,
  encodeScopeProofField,
  isPgCanonInvariantError,
  MAX_ALLOWED_TEXT_SCOPE_ID_BYTES,
  PG_INT8_MAX,
  PG_INT8_MIN,
} from "../src/index.js";
import { canonicalizeIdentityArg } from "../src/scopes.js";

function expectInvariantCode(fn: () => unknown, code: string): void {
  try {
    fn();
    expect.unreachable(`Expected PgCanonInvariantError(${code})`);
  } catch (err) {
    expect(isPgCanonInvariantError(err) && err.code === code, `Got: ${String(err)}`).toBe(true);
  }
}

describe("ADR-008 ScopeId design spike (@pgcanon/core)", () => {
  describe("defineScopeIdProfile", () => {
    it("defaults all three axes to frozen uuid specs", () => {
      const p1 = defineScopeIdProfile();
      const p2 = defineScopeIdProfile({});
      const p3 = defineScopeIdProfile({ tenant: undefined, user: undefined, actor: undefined });
      expect(p1).toBe(DEFAULT_SCOPE_ID_PROFILE);
      expect(p2).toBe(DEFAULT_SCOPE_ID_PROFILE);
      expect(p3).toBe(DEFAULT_SCOPE_ID_PROFILE);
      expect(Object.isFrozen(p1)).toBe(true);
      expect(p1.tenant).toEqual({ kind: "uuid", pgType: "uuid" });
      expect(p1.user).toEqual({ kind: "uuid", pgType: "uuid" });
      expect(p1.actor).toEqual({ kind: "uuid", pgType: "uuid" });
    });

    it("supports independent mixed-kind axes and clones stateless regexes", () => {
      const userRe = /^usr_[0-9A-HJKMNP-TV-Z]{26}$/;
      const profile = defineScopeIdProfile({
        tenant: { kind: "text", prefix: "org_", maxLength: 64 },
        user: { kind: "text", prefix: "usr_", pattern: userRe },
        actor: { kind: "bigint", allowZeroOrNegative: false },
      });
      expect(Object.isFrozen(profile)).toBe(true);
      expect(Object.isFrozen(profile.tenant)).toBe(true);
      expect(Object.isFrozen(profile.user)).toBe(true);
      expect(Object.isFrozen(profile.actor)).toBe(true);
      expect(profile.tenant).toEqual({
        kind: "text",
        pgType: "text",
        maxLength: 64,
        prefix: "org_",
      });
      expect(profile.user.kind).toBe("text");
      if (profile.user.kind === "text") {
        expect(profile.user.maxLength).toBe(DEFAULT_MAX_TEXT_SCOPE_ID_BYTES);
        expect(profile.user.pattern).not.toBe(userRe);
        expect(profile.user.pattern?.source).toBe(userRe.source);
      }
      expect(profile.actor).toEqual({
        kind: "bigint",
        pgType: "bigint",
        allowZeroOrNegative: false,
      });
    });

    it("accepts shorthand string kinds and keeps omitted axes on uuid", () => {
      const profile = defineScopeIdProfile({ tenant: "text", actor: "bigint" });
      expect(profile.tenant).toEqual({
        kind: "text",
        pgType: "text",
        maxLength: DEFAULT_MAX_TEXT_SCOPE_ID_BYTES,
      });
      expect(profile.user).toEqual({ kind: "uuid", pgType: "uuid" });
      expect(profile.actor).toEqual({
        kind: "bigint",
        pgType: "bigint",
        allowZeroOrNegative: true,
      });
    });

    it("fails closed on unknown axes, invalid bounds, oversized prefix, and stateful regexes", () => {
      expectInvariantCode(
        () => defineScopeIdProfile({ tenantId: "text" } as never),
        "PGCANON_INVALID_SCOPE_ID_SPEC",
      );
      expectInvariantCode(
        () => defineScopeIdProfile(["uuid"] as never),
        "PGCANON_INVALID_SCOPE_ID_SPEC",
      );
      expectInvariantCode(
        () => defineScopeIdProfile({ tenant: "int4" as never }),
        "PGCANON_INVALID_SCOPE_ID_SPEC",
      );
      expectInvariantCode(
        () => defineScopeIdProfile({ tenant: { kind: "text", maxLength: 0 } }),
        "PGCANON_INVALID_SCOPE_ID_SPEC",
      );
      expectInvariantCode(
        () =>
          defineScopeIdProfile({
            tenant: { kind: "text", maxLength: MAX_ALLOWED_TEXT_SCOPE_ID_BYTES + 1 },
          }),
        "PGCANON_INVALID_SCOPE_ID_SPEC",
      );
      expectInvariantCode(
        () => defineScopeIdProfile({ tenant: { kind: "text", maxLength: 1.5 } }),
        "PGCANON_INVALID_SCOPE_ID_SPEC",
      );
      expectInvariantCode(
        () => defineScopeIdProfile({ tenant: { kind: "text", prefix: "org_", maxLength: 4 } }),
        "PGCANON_INVALID_SCOPE_ID_SPEC",
      );
      expectInvariantCode(
        () => defineScopeIdProfile({ tenant: { kind: "text", prefix: " usr_" } }),
        "PGCANON_INVALID_SCOPE_ID_SPEC",
      );
      expectInvariantCode(
        () => defineScopeIdProfile({ tenant: { kind: "text", pattern: /^usr_/g } }),
        "PGCANON_INVALID_SCOPE_ID_SPEC",
      );
      expectInvariantCode(
        () => defineScopeIdProfile({ tenant: { kind: "text", pattern: /^usr_/y } }),
        "PGCANON_INVALID_SCOPE_ID_SPEC",
      );
      expectInvariantCode(
        () =>
          defineScopeIdProfile({
            actor: { kind: "bigint", allowZeroOrNegative: "no" as unknown as boolean },
          }),
        "PGCANON_INVALID_SCOPE_ID_SPEC",
      );
      expectInvariantCode(
        () => defineScopeIdProfile({ tenant: { kind: "uuid", maxLength: 36 } as never }),
        "PGCANON_INVALID_SCOPE_ID_SPEC",
      );
      expectInvariantCode(
        () => defineScopeIdProfile({ tenant: { kind: "text", maxBytes: 64 } as never }),
        "PGCANON_INVALID_SCOPE_ID_SPEC",
      );
      expectInvariantCode(
        () => defineScopeIdProfile({ actor: { kind: "bigint", positiveOnly: true } as never }),
        "PGCANON_INVALID_SCOPE_ID_SPEC",
      );
      expectInvariantCode(
        () => canonicalizeScopeId("org_1", { kind: "text", maxBytes: 64 } as never, "tenantId"),
        "PGCANON_INVALID_SCOPE_ID_SPEC",
      );
    });
  });

  describe("canonicalizeScopeId (uuid)", () => {
    it("matches canonicalizeIdentityArg across accepted UUID spellings and rejections", () => {
      const inputs = [
        "01960000-0000-7000-8000-000000000001",
        "01960000000070008000000000000001",
        "{01960000-0000-7000-8000-000000000001}",
        "  01960000-0000-7000-8000-000000000001  ",
        "01960000-0000-7000-8000-0000000000AB",
      ];
      for (const raw of inputs) {
        expect(canonicalizeScopeId(raw, "uuid", "tenantId")).toBe(
          canonicalizeIdentityArg(raw, "tenantId"),
        );
      }
      for (const bad of [
        "",
        "usr_01JXYZ0123456789ABCDEFGHJK",
        "{01960000-0000-7000-8000-000000000001",
      ]) {
        expectInvariantCode(
          () => canonicalizeIdentityArg(bad, "tenantId"),
          "PGCANON_INVALID_SCOPE_ARG",
        );
        expectInvariantCode(
          () => canonicalizeScopeId(bad, { kind: "uuid" }, "tenantId"),
          "PGCANON_INVALID_SCOPE_ARG",
        );
      }
      expectInvariantCode(
        () => canonicalizeScopeId(1n, "uuid", "tenantId"),
        "PGCANON_INVALID_SCOPE_ARG",
      );
    });
  });

  describe("canonicalizeScopeId (text)", () => {
    it("accepts prefixed ULIDs and prefixed hex IDs without mutating bytes", () => {
      const ulidProfile = defineScopeIdProfile({
        tenant: { kind: "text", prefix: "org_", pattern: /^org_[0-9A-HJKMNP-TV-Z]{26}$/ },
        user: { kind: "text", prefix: "usr_", pattern: /^usr_[0-9A-HJKMNP-TV-Z]{26}$/ },
        actor: { kind: "text", prefix: "proj_", pattern: /^proj_[0-9A-HJKMNP-TV-Z]{26}$/ },
      });
      const orgId = "org_01J0000000000000000000000A";
      const usrId = "usr_01J0000000000000000000000B";
      const projUlid = "proj_01J0000000000000000000000C";
      expect(canonicalizeScopeId(orgId, ulidProfile.tenant, "tenantId")).toBe(orgId);
      expect(canonicalizeScopeId(usrId, ulidProfile.user, "userId")).toBe(usrId);
      expect(canonicalizeScopeId(projUlid, ulidProfile.actor, "actorId")).toBe(projUlid);

      const acctHex = `acct_${"a1b2c3d4".repeat(4)}`;
      expect(
        canonicalizeScopeId(
          acctHex,
          { kind: "text", prefix: "acct_", pattern: /^acct_[0-9a-f]{32}$/ },
          "tenantId",
        ),
      ).toBe(acctHex);

      // Delimiters are permitted when no pattern restricts them (proof framing handles them safely).
      expect(canonicalizeScopeId("org|a:b", "text", "tenantId")).toBe("org|a:b");
    });

    it("rejects empty, whitespace-padded, control/NUL, unpaired surrogate, over-length, prefix, and pattern mismatches", () => {
      expectInvariantCode(
        () => canonicalizeScopeId("", "text", "tenantId"),
        "PGCANON_INVALID_SCOPE_ARG",
      );
      expectInvariantCode(
        () => canonicalizeScopeId("   ", "text", "tenantId"),
        "PGCANON_INVALID_SCOPE_ARG",
      );
      expectInvariantCode(
        () => canonicalizeScopeId(" org_1", "text", "tenantId"),
        "PGCANON_INVALID_SCOPE_ARG",
      );
      expectInvariantCode(
        () => canonicalizeScopeId("org_1 ", "text", "tenantId"),
        "PGCANON_INVALID_SCOPE_ARG",
      );
      expectInvariantCode(
        () => canonicalizeScopeId("\u00a0org_1", "text", "tenantId"),
        "PGCANON_INVALID_SCOPE_ARG",
      );
      expectInvariantCode(
        () => canonicalizeScopeId("org\0_1", "text", "tenantId"),
        "PGCANON_INVALID_SCOPE_ARG",
      );
      expectInvariantCode(
        () => canonicalizeScopeId("org\n_1", "text", "tenantId"),
        "PGCANON_INVALID_SCOPE_ARG",
      );
      expectInvariantCode(
        () => canonicalizeScopeId("org\t_1", "text", "tenantId"),
        "PGCANON_INVALID_SCOPE_ARG",
      );
      expectInvariantCode(
        () => canonicalizeScopeId("org\x7f_1", "text", "tenantId"),
        "PGCANON_INVALID_SCOPE_ARG",
      );
      expectInvariantCode(
        () => canonicalizeScopeId("org\u0085_1", "text", "tenantId"),
        "PGCANON_INVALID_SCOPE_ARG",
      );
      expectInvariantCode(
        () => canonicalizeScopeId("org_\ud800", "text", "tenantId"),
        "PGCANON_INVALID_SCOPE_ARG",
      );
      expectInvariantCode(
        () => canonicalizeScopeId("é".repeat(5), { kind: "text", maxLength: 9 }, "tenantId"),
        "PGCANON_INVALID_SCOPE_ARG",
      );
      expect(canonicalizeScopeId("é".repeat(5), { kind: "text", maxLength: 10 }, "tenantId")).toBe(
        "é".repeat(5),
      );
      expectInvariantCode(
        () => canonicalizeScopeId("usr_", { kind: "text", prefix: "usr_" }, "userId"),
        "PGCANON_INVALID_SCOPE_ARG",
      );
      expectInvariantCode(
        () => canonicalizeScopeId("org_123", { kind: "text", prefix: "usr_" }, "userId"),
        "PGCANON_INVALID_SCOPE_ARG",
      );
      expectInvariantCode(
        () =>
          canonicalizeScopeId(
            "usr_lowercase",
            { kind: "text", prefix: "usr_", pattern: /^usr_[0-9A-HJKMNP-TV-Z]{26}$/ },
            "userId",
          ),
        "PGCANON_INVALID_SCOPE_ARG",
      );
      expectInvariantCode(
        () => canonicalizeScopeId(42n, "text", "tenantId"),
        "PGCANON_INVALID_SCOPE_ARG",
      );
    });
  });

  describe("canonicalizeScopeId (bigint)", () => {
    it("accepts signed int8 boundaries as bigint or canonical decimal strings", () => {
      expect(canonicalizeScopeId(PG_INT8_MIN, "bigint", "tenantId")).toBe("-9223372036854775808");
      expect(canonicalizeScopeId("-9223372036854775808", "bigint", "tenantId")).toBe(
        "-9223372036854775808",
      );
      expect(canonicalizeScopeId(PG_INT8_MAX, "bigint", "tenantId")).toBe("9223372036854775807");
      expect(canonicalizeScopeId("9223372036854775807", "bigint", "tenantId")).toBe(
        "9223372036854775807",
      );
      expect(canonicalizeScopeId(0n, "bigint", "tenantId")).toBe("0");
      expect(canonicalizeScopeId("0", "bigint", "tenantId")).toBe("0");
      expect(canonicalizeScopeId(9007199254740993777n, "bigint", "tenantId")).toBe(
        "9007199254740993777",
      );
    });

    it("rejects overflow, non-canonical decimal strings, JS numbers, and non-positive IDs when configured", () => {
      expectInvariantCode(
        () => canonicalizeScopeId(PG_INT8_MAX + 1n, "bigint", "tenantId"),
        "PGCANON_INVALID_SCOPE_ARG",
      );
      expectInvariantCode(
        () => canonicalizeScopeId("9223372036854775808", "bigint", "tenantId"),
        "PGCANON_INVALID_SCOPE_ARG",
      );
      expectInvariantCode(
        () => canonicalizeScopeId(PG_INT8_MIN - 1n, "bigint", "tenantId"),
        "PGCANON_INVALID_SCOPE_ARG",
      );
      for (const bad of ["", "00", "01", "-01", "-0", "+1", " 1", "1 ", "1.0", "1e3", "1_000"]) {
        expectInvariantCode(
          () => canonicalizeScopeId(bad, "bigint", "tenantId"),
          "PGCANON_INVALID_SCOPE_ARG",
        );
      }
      expectInvariantCode(
        () => canonicalizeScopeId(123 as unknown as bigint, "bigint", "tenantId"),
        "PGCANON_INVALID_SCOPE_ARG",
      );

      const positive = { kind: "bigint", allowZeroOrNegative: false } as const;
      expect(canonicalizeScopeId(1n, positive, "tenantId")).toBe("1");
      expect(canonicalizeScopeId("1", positive, "tenantId")).toBe("1");
      expectInvariantCode(
        () => canonicalizeScopeId(0n, positive, "tenantId"),
        "PGCANON_INVALID_SCOPE_ARG",
      );
      expectInvariantCode(
        () => canonicalizeScopeId(-1n, positive, "tenantId"),
        "PGCANON_INVALID_SCOPE_ARG",
      );
    });
  });

  describe("encodeScopeProofField", () => {
    it("produces injective UTF-8 byte-length-prefixed framing immune to delimiters", () => {
      const tupleA = encodeScopeProofField("a|b") + encodeScopeProofField("c");
      const tupleB = encodeScopeProofField("a") + encodeScopeProofField("b|c");
      expect(tupleA).toBe("3:a|b1:c");
      expect(tupleB).toBe("1:a3:b|c");
      expect(tupleA).not.toBe(tupleB);

      // Colon-bearing and length-spoofing inputs remain unambiguous.
      const colonA = encodeScopeProofField("1:a") + encodeScopeProofField("b");
      const colonB = encodeScopeProofField("1") + encodeScopeProofField("a1:b");
      expect(colonA).toBe("3:1:a1:b");
      expect(colonB).toBe("1:14:a1:b");
      expect(colonA).not.toBe(colonB);

      // Empty string frames cleanly as "0:".
      expect(encodeScopeProofField("")).toBe("0:");

      // Multibyte UTF-8 uses byte length, NOT JS UTF-16 code-unit length.
      expect(encodeScopeProofField("é")).toBe("2:é");
      expect(encodeScopeProofField("😀")).toBe("4:😀");
      expect(encodeScopeProofField("org_🚀")).toBe("8:org_🚀");
    });

    it("rejects non-strings, NUL bytes, and unpaired UTF-16 surrogates", () => {
      expectInvariantCode(() => encodeScopeProofField("a\0b"), "PGCANON_INVALID_SCOPE_ARG");
      expectInvariantCode(() => encodeScopeProofField("a\ud800"), "PGCANON_INVALID_SCOPE_ARG");
      expectInvariantCode(
        () => encodeScopeProofField(42 as unknown as string),
        "PGCANON_INVALID_SCOPE_ARG",
      );
    });
  });
});
