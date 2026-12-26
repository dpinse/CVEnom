import type { Query, QueryClient } from "@tanstack/react-query";
import { LANE_CAP, qk } from "./queries";
import { RANGES, type RangeKey } from "./range";
import type { CveItem, LanesOut } from "./types";

/** The dashboard's shared reads: the server tracks, per range, which of these changed (api/dashboard.py). */
export const DASH_ROOTS = ["lanes", "summary", "volume", "geo", "loud"] as const;
type DashRoot = (typeof DASH_ROOTS)[number];

export const isDashRoot = (root: unknown): root is DashRoot => (DASH_ROOTS as readonly unknown[]).includes(root);

interface LanesPatch {
  /** every row of each lane, in order: [cve_id, recent_story_count] */
  lanes: Record<string, { total: number; rows: [string, number][] }>;
  /** only the items that are new or changed */
  items: Record<string, CveItem>;
}
interface RangeBlock {
  changed: string[];
  data: Record<string, unknown>;
}
export type Dash = Partial<Record<RangeKey, RangeBlock>>;

/** The lanes after `patch`, or null when a row it names is not here (the tab must fetch). */
export function patchLanes(old: LanesOut, patch: LanesPatch): LanesOut | null {
  const have = new Map<string, CveItem>();
  for (const lane of Object.values(old)) for (const i of lane.items) have.set(i.cve_id, i);
  const out: Record<string, { total: number; items: CveItem[] }> = {};
  for (const [name, { total, rows }] of Object.entries(patch.lanes)) {
    const items: CveItem[] = [];
    for (const [id, stories] of rows) {
      const item = patch.items[id] ?? have.get(id);
      if (!item) return null;
      items.push(item.recent_story_count === stories ? item : { ...item, recent_story_count: stories });
    }
    out[name] = { total, items };
  }
  return out as unknown as LanesOut;
}

/** The ranges some mounted component is showing, in a fixed order. */
export function watchedRanges(qc: QueryClient): RangeKey[] {
  const active = qc.getQueryCache().findAll({ type: "active" });
  return RANGES.filter((r) => active.some((q) => isDashRoot(q.queryKey[0]) && q.queryKey[1] === r));
}

/** Matches every query of one dashboard part at one range, the country panel ("geo", "country", cc, range) included. */
export const isPartAt = (part: string, range: string) => (q: Query) =>
  q.queryKey[0] === part && q.queryKey.includes(range);

/**
 * Put pushed data in the cache. Returns the `[part, range]` pairs that must be fetched instead.
 * `outdated`: a refetch is already owed, so what is here is not the version a patch builds on.
 */
export function applyDash(
  qc: QueryClient,
  dash: Dash,
  outdated: (part: string, range: RangeKey) => boolean = () => false,
): [string, RangeKey][] {
  const fetch: [string, RangeKey][] = [];
  for (const range of RANGES) {
    const block = dash[range];
    for (const part of block ? block.changed : DASH_ROOTS) {
      if (!block || outdated(part, range) || !setPart(qc, part, range, block.data[part])) fetch.push([part, range]);
    }
  }
  return fetch;
}

function setPart(qc: QueryClient, part: string, range: RangeKey, data: unknown): boolean {
  if (data === undefined) return false;
  const queryKey =
    part === "lanes" ? qk.lanes(range, LANE_CAP) : part === "summary" ? qk.summary(range) : qk.volume(range);
  const state = qc.getQueryState(queryKey);
  if (!state) return true; // nothing on this page shows it
  // A fetch under way may have started before this change and would overwrite it.
  if (state.fetchStatus !== "idle" || state.isInvalidated || state.data === undefined) return false;
  const next = part === "lanes" ? patchLanes(state.data as LanesOut, data as LanesPatch) : data;
  if (next === null) return false;
  qc.setQueryData(queryKey, next);
  return true;
}
