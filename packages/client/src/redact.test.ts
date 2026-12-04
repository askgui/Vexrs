import { describe, expect, it } from "vitest";
import { redact } from "./redact.js";
import { formatContext } from "./format.js";

describe("redact", () => {
  it("masks sensitive fields at any depth, case-insensitively", () => {
    const input = { user: "ana", Password: "x", nested: { apiKey: "k", list: [{ token: "t", ok: 1 }] } };
    expect(redact(input, ["password", "apikey", "token"])).toEqual({
      user: "ana",
      Password: "[REDACTED]",
      nested: { apiKey: "[REDACTED]", list: [{ token: "[REDACTED]", ok: 1 }] },
    });
  });

  it("does not mutate the input", () => {
    const input = { password: "x" };
    redact(input, ["password"]);
    expect(input.password).toBe("x");
  });
});

describe("formatContext", () => {
  it("formats org/tenant and org-only", () => {
    expect(formatContext({ org: "acme", tenant: "prod" })).toBe("acme/prod");
    expect(formatContext({ org: "acme" })).toBe("acme/");
  });
  it("returns undefined without org", () => {
    expect(formatContext(undefined)).toBeUndefined();
    expect(formatContext({ tenant: "prod" })).toBeUndefined();
  });
});
