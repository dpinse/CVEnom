import { describe, expect, it } from "vitest";
import { outlookOf } from "./outlook";
import type { SummaryOut } from "./types";

const s = (o: Partial<SummaryOut>): SummaryOut => ({
  range: "7d",
  new_kev: 0,
  new_kev_cisa: 0,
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
    expect(outlookOf(s({ new_kev_cisa: 1, public_exploits: 4 }), "7d")).toMatchObject({
      level: "Enhanced",
      because: ["1 new CISA KEV listing"],
    });
  });
  it("is Moderate on new KEV plus a deadline this week (the fixture case)", () => {
    expect(outlookOf(s({ new_kev_cisa: 2, kev_due_soon: 1, new_critical: 3, public_exploits: 2 }), "7d")).toEqual({
      level: "Moderate",
      step: 4,
      because: ["2 new CISA KEV listings", "1 KEV deadline this week"],
    });
  });
  it("is High on sixteen deadlines this week, not on a normal week's load", () => {
    expect(outlookOf(s({ kev_due_soon: 16 }), "7d")).toMatchObject({ level: "High", step: 5 });
    expect(outlookOf(s({ new_kev_cisa: 1, kev_due_soon: 15 }), "7d").level).toBe("Moderate");
  });
  it("normalises new KEV to a weekly rate across ranges", () => {
    // windows are days + 1 calendar days (kev_added is a date)
    expect(outlookOf(s({ new_kev_cisa: 19 }), "7d").level).toBe("High"); // 16.6 a week
    expect(outlookOf(s({ new_kev_cisa: 18 }), "7d").level).toBe("Enhanced"); // 15.75 a week
    expect(outlookOf(s({ new_kev_cisa: 19 }), "30d").level).toBe("Enhanced"); // 4.3 a week
    expect(outlookOf(s({ new_kev_cisa: 4 }), "24h").level).toBe("Enhanced"); // 14 a week
    expect(outlookOf(s({ new_kev_cisa: 5 }), "24h").level).toBe("High"); // 17.5 a week
  });
  it("ignores non-CISA KEV listings (VulnCheck volume would pin it at High)", () => {
    expect(outlookOf(s({ new_kev: 120 }), "7d").level).toBe("Marginal");
  });
  it("treats missing or negative counts as zero", () => {
    expect(outlookOf(s({ new_kev_cisa: Number.NaN, kev_due_soon: -2 }), "7d").level).toBe("Marginal");
  });
});
