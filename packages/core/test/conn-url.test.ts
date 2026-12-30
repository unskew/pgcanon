import { inspect } from "node:util";
import pg from "pg";
import { describe, expect, it } from "vitest";
import { normalizePgConnectionString, rewritePgConnectionString } from "../src/conn-url.js";

const creds = (connectionString: string) => {
  const { user, password } = new pg.Client({ connectionString });
  return { user, password };
};

const thrownBy = (fn: () => unknown): unknown => {
  try {
    fn();
  } catch (err) {
    return err;
  }
  return expect.unreachable("expected a throw");
};

describe("connection string credentials and redaction", () => {
  it.each([
    ["empty parameters", "postgres://alice:pw@/db?user=&password=", "alice", "pw"],
    ["last duplicate empty", "postgres://alice:pw@/db?user=bob&user=", "alice", "pw"],
    ["last duplicate set", "postgres://alice:pw@/db?user=&user=bob", "bob", "pw"],
    ["keys pg ignores", "postgres://alice:pw@/db?USER=bob&PASSWORD=x", "alice", "pw"],
    ["query wins", "postgres://alice:pw@/db?user=bob&password=q", "bob", "q"],
  ])("normalizes like pg: %s", (_name, raw, user, password) => {
    expect(creds(raw)).toEqual({ user, password });
    expect(creds(normalizePgConnectionString(raw))).toEqual({ user, password });
  });

  it("keeps the password when the override matches the user pg would use", () => {
    const url = rewritePgConnectionString("postgres://alice:pw@localhost/db?user=", {
      user: "alice",
    });
    expect(creds(url)).toEqual({ user: "alice", password: "pw" });
  });

  it("does not carry a password over to a user named only by an ignored key", () => {
    const url = new URL(
      rewritePgConnectionString("postgres://alice:pw@localhost/db?USER=bob", { user: "bob" }),
    );
    expect(url.username).toBe("bob");
    expect(url.password).toBe("");
  });

  it("treats an empty libpq host as absent", () => {
    const url = rewritePgConnectionString("host='' port=5433 user=alice password=pw dbname=db", {
      database: "other",
    });
    const client = new pg.Client({ connectionString: url });
    expect(client.user).toBe("alice");
    expect(client.password).toBe("pw");
    expect(client.port).toBe(5433);
    expect(client.database).toBe("other");
  });

  it.each([
    "postgresql+asyncpg://alice:s3cretpw@h/db",
    "host=h password=my s3cretpw user=alice",
    "postgres://alice:s3cretpw@h1:5432,h2:5432/db",
  ])("does not expose the password when rejecting input: %#", (raw) => {
    const err = thrownBy(() => rewritePgConnectionString(raw, { database: "x" }));
    expect(err).toMatchObject({ code: "PGCANON_INVALID_CONN_STRING" });
    expect(inspect(err, { depth: null, showHidden: true })).not.toContain("s3cretpw");
  });
});
