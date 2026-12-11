import type { RangeKey } from "./range";
import type { SummaryOut } from "./types";

/** The outlook scale, lowest first. Index + 1 is the --oN token that colours it. */
export const OUTLOOK_LEVELS = ["Marginal", "Slight", "Enhanced", "Moderate", "High"] as const;
export type OutlookLevel = (typeof OUTLOOK_LEVELS)[number];

const RANGE_DAYS: Record<RangeKey, number> = { "24h": 1, "7d": 7, "14d": 14, "30d": 30 };

export interface Outlook {
  level: OutlookLevel;
  /** 1..5, for the --oN token and the scale marker. */
  step: number;
  /** The inputs that set the level, in plain words, for the banner. */
  because: string[];
}

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/**
 * The published rule (PRODUCT.md / dashboard brief): new KEV listings are normalised to a weekly rate so every range
 * compares fairly; KEV deadlines are already "this week". Only CISA listings count (VulnCheck adds ~15 a day, so it
 * would pin the level); CISA's baseline is ~8 listings and deadlines a week, so High means about double that.
 *   High      deadlines this week >= 16, or >= 16 new CISA KEV listings a week
 *   Moderate  >= 1 new CISA KEV listing and >= 1 deadline this week
 *   Enhanced  >= 1 new CISA KEV listing
 *   Slight    >= 1 public exploit or new critical CVE
 *   Marginal  otherwise
 */
export function outlookOf(s: SummaryOut, range: RangeKey): Outlook {
  const n = (v: number) => (Number.isFinite(v) && v > 0 ? v : 0);
  const kev = n(s.new_kev_cisa);
  const due = n(s.kev_due_soon);
  const crit = n(s.new_critical);
  const poc = n(s.public_exploits);
  // kev_added is a date and the backend counts from today - days, so the window spans days + 1 calendar days.
  const weeklyKev = (kev * 7) / (RANGE_DAYS[range] + 1);
  const kevText = plural(kev, "new CISA KEV listing", "new CISA KEV listings");
  const dueText = plural(due, "KEV deadline this week", "KEV deadlines this week");

  let level: OutlookLevel;
  let because: string[];
  if (due >= 16 || weeklyKev >= 16) {
    level = "High";
    because = [due >= 16 ? dueText : kevText];
  } else if (kev >= 1 && due >= 1) {
    level = "Moderate";
    because = [kevText, dueText];
  } else if (kev >= 1) {
    level = "Enhanced";
    because = [kevText];
  } else if (poc >= 1 || crit >= 1) {
    level = "Slight";
    because = [
      ...(poc >= 1 ? [plural(poc, "public exploit", "public exploits")] : []),
      ...(crit >= 1 ? [plural(crit, "new critical CVE", "new critical CVEs")] : []),
    ];
  } else {
    level = "Marginal";
    because = ["no new KEV listings, deadlines, exploits or critical CVEs"];
  }
  return { level, step: OUTLOOK_LEVELS.indexOf(level) + 1, because };
}
