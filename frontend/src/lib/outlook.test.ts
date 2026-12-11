import { describe, expect, it } from "vitest";
import { outlookOf } from "./outlook";
import type { SummaryOut } from "./types";

const s = (o: Partial<SummaryOut>): SummaryOut => ({
  range: "7d",
  new_kev: 0,
  kev_due_soon: 0,
  new_critical: 0,
  public_exploits: 0,
  latest_kev_added: null,
  ...o,
});

describe("outlookOf", () => {
  it("is Marginal when nothing is happening", () => {
    expect(outlookOf(s({}), "7d")).toMatchObject({ level: "Marginal", step: 1 });
  });
  it("is Slight on a public exploit or a new critical alone", () => {
    expect(outlookOf(s({ public_exploits: 1 }), "7d").level).toBe("Slight");
    expect(outlookOf(s({ new_critical: 2 }), "7d")).toMatchObject({
      level: "Slight",
      because: ["2 new critical CVEs"],
    });
  });
  it("is Enhanced on a new KEV listing without a deadline", () => {
    expect(outlookOf(s({ new_kev: 1, public_exploits: 4 }), "7d")).toMatchObject({
      level: "Enhanced",
      because: ["1 new KEV listing"],
    });
  });
  it("is Moderate on new KEV plus a deadline this week (the fixture case)", () => {
    expect(outlookOf(s({ new_kev: 2, kev_due_soon: 1, new_critical: 3, public_exploits: 2 }), "7d")).toEqual({
      level: "Moderate",
      step: 4,
      because: ["2 new KEV listings", "1 KEV deadline this week"],
    });
  });
  it("is High on three deadlines this week", () => {
    expect(outlookOf(s({ kev_due_soon: 3 }), "7d")).toMatchObject({ level: "High", step: 5 });
  });
  it("normalises new KEV to a weekly rate across ranges", () => {
    expect(outlookOf(s({ new_kev: 8 }), "7d").level).toBe("High");
    expect(outlookOf(s({ new_kev: 8 }), "30d").level).toBe("Enhanced"); // 1.9 a week
    expect(outlookOf(s({ new_kev: 2 }), "24h").level).toBe("High"); // 14 a week
  });
  it("treats missing or negative counts as zero", () => {
    expect(outlookOf(s({ new_kev: Number.NaN, kev_due_soon: -2 }), "7d").level).toBe("Marginal");
  });
});
