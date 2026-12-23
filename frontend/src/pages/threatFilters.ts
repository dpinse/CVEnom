import type { CveQuery, SevKey, StatusKey, ThreatsSort, AddedKey } from "../lib/types";
import { cleanQ, PAGE_SIZE, parseAdded, parsePage } from "./threatsShared";

export const STATUSES: { key: StatusKey; label: string }[] = [
  { key: "exploited", label: "Exploited" },
  { key: "likely", label: "Likely next" },
  { key: "news", label: "In the news" },
];
export const SEVERITIES: { key: SevKey; label: string }[] = [
  { key: "low", label: "Low" },
  { key: "med", label: "Medium" },
  { key: "high", label: "High" },
  { key: "crit", label: "Critical" },
];
export const SORTS: { key: ThreatsSort; label: string; hint: string }[] = [
  { key: "newest", label: "Newest", hint: "Most recently published first" },
  { key: "hot", label: "Hot", hint: "Exploited first, then EPSS, CVSS and news" },
  { key: "trending", label: "Trending", hint: "Most news stories in the last 7 days" },
  {
    key: "priority",
    label: "Priority",
    hint: "Added in the last 48h first, then ransomware, EPSS, CVSS, PoC, no patch",
  },
  { key: "due", label: "KEV due", hint: "Soonest CISA deadline first" },
];

export interface ThreatFilters {
  q?: string;
  added: AddedKey;
  /** Any of these (a union); empty = all. */
  status: StatusKey[];
  /** Dashboard deep link: hide KEV entries (new critical, not yet exploited). */
  excludeKev: boolean;
  /** Dashboard deep link: KEV deadline within 7 days. */
  due: boolean;
  sev: SevKey[];
  poc: boolean;
  nopatch: boolean;
  sort: ThreatsSort;
  page: number;
  /** Only CVEs of the vendors the user follows, or affecting their software. */
  mine: boolean;
  /** Watchlist deep link: one vendor, optionally one of its products. */
  vendor?: string;
  product?: string;
  /** Watchlist deep link: one of the user's own products. */
  software?: number;
  /** Volume chart drill-in: CVEs published on this UTC day (YYYY-MM-DD). */
  published?: string;
}

/** The API's length limit for a vendor or product name. */
const MAX_VENDOR = 128;

/** Every URL param the CVEs tab owns (the drawer selection params are not in this list). */
export const FILTER_KEYS = [
  "q",
  "added",
  "status",
  "exclude_kev",
  "due",
  "sev",
  "poc",
  "nopatch",
  "sort",
  "page",
  "published",
  "mine",
  "vendor",
  "product",
  "software",
] as const;

/** A real calendar day as YYYY-MM-DD, else undefined. */
export function parseDay(raw: string | null): string | undefined {
  if (!raw || !/^\d{4}-\d{2}-\d{2}$/.test(raw)) return undefined;
  const d = new Date(`${raw}T00:00:00Z`);
  return !Number.isNaN(d.getTime()) && d.toISOString().startsWith(raw) ? raw : undefined;
}

/** Pure: reads filters from URL params; every invalid value falls back to its default. */
export function parseThreatFilters(sp: URLSearchParams): ThreatFilters {
  const sort = sp.get("sort");
  const statusParam = new Set((sp.get("status") ?? "").split(","));
  const sevParam = new Set((sp.get("sev") ?? "").split(","));
  // Old links used status=critical, which is the Critical severity chip.
  if (statusParam.has("critical")) sevParam.add("crit");
  const vendor = cleanQ(sp.get("vendor"))?.slice(0, MAX_VENDOR);
  return {
    q: cleanQ(sp.get("q")),
    added: parseAdded(sp.get("added")),
    status: STATUSES.map((s) => s.key).filter((k) => statusParam.has(k)),
    excludeKev: sp.get("exclude_kev") === "1",
    due: sp.get("due") === "7d",
    sev: SEVERITIES.map((s) => s.key).filter((k) => sevParam.has(k)),
    poc: sp.get("poc") === "1",
    nopatch: sp.get("nopatch") === "1",
    sort: SORTS.some((s) => s.key === sort) ? (sort as ThreatsSort) : "newest",
    page: parsePage(sp.get("page")),
    published: parseDay(sp.get("published")),
    mine: sp.get("mine") === "1",
    vendor,
    software: /^[1-9]\d{0,8}$/.test(sp.get("software") ?? "") ? Number(sp.get("software")) : undefined,
    product: vendor && cleanQ(sp.get("product"))?.slice(0, MAX_VENDOR),
  };
}

/** Pure: the API query for a filter set. Defaults are omitted. */
export function toCveQuery(f: ThreatFilters): CveQuery {
  const out: CveQuery = { page: f.page, page_size: PAGE_SIZE };
  if (f.q) out.q = f.q;
  if (f.added !== "any") out.added = f.added;
  if (f.status.length) out.status = f.status.join(",");
  if (f.excludeKev) out.exclude_kev = true;
  if (f.due) out.due = "7d";
  if (f.sev.length) out.sev = f.sev.join(",");
  if (f.poc) out.poc = true;
  if (f.nopatch) out.nopatch = true;
  if (f.sort !== "newest") out.sort = f.sort;
  if (f.mine) out.mine = true;
  if (f.vendor) out.vendor = f.vendor;
  if (f.product) out.product = f.product;
  if (f.software) out.software = f.software;
  if (f.published) out.from = out.to = f.published;
  return out;
}
