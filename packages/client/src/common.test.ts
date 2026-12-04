import { describe, expect, it } from "vitest";
import { formatCivilDate, isValidCivilDate, parseDecimalText } from "./common.js";

describe("common helpers (§10.2)", () => {
  it("validates textual decimals without float conversion", () => {
    expect(parseDecimalText(" 12.34 ")).toBe("12.34");
    expect(parseDecimalText("-0.01")).toBe("-0.01");
    expect(() => parseDecimalText("NaN")).toThrow();
    expect(() => parseDecimalText("12.")).toThrow();
  });

  it("validates and formats CivilDate", () => {
    expect(isValidCivilDate({ year: 2024, month: 2, day: 29 })).toBe(true);
    expect(isValidCivilDate({ year: 2025, month: 2, day: 29 })).toBe(false);
    expect(formatCivilDate({ year: 2026, month: 4, day: 7 })).toBe("2026-04-07");
  });
});
