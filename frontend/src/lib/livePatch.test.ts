import { QueryClient } from "@tanstack/react-query";
import { describe, expect, test } from "vitest";
import { applyDash, patchLanes } from "./livePatch";
import { LANE_CAP, qk } from "./queries";
import type { CveItem, LanesOut } from "./types";

const item = (id: string, over: Partial<CveItem> = {}) =>
  ({ cve_id: id, cvss: 5, recent_story_count: 0, summary: "", ...over }) as CveItem;
const lanes = (...ids: string[]) =>
  ({ EXPLOITED: { total: ids.length, items: ids.map((i) => item(i)) }, LIKELY: { total: 0, items: [] } }) as unknown as LanesOut;
const patch = (rows: [string, number][], items: Record<string, CveItem> = {}) => ({
  lanes: { EXPLOITED: { total: 7, rows }, LIKELY: { total: 0, rows: [] } },
  items,
});

describe("patchLanes", () => {
  test("reorders, adds, drops, replaces, and takes every story count", () => {
    const next = patchLanes(lanes("A", "B", "C"), patch([["D", 1], ["B", 3], ["A", 0]], { D: item("D", { recent_story_count: 1 }), A: item("A", { cvss: 9 }) }));
    expect(next?.EXPLOITED).toEqual({
      total: 7,
      items: [item("D", { recent_story_count: 1 }), item("B", { recent_story_count: 3 }), item("A", { cvss: 9 })],
    });
  });

  test("a row it does not have means fetch", () => {
    expect(patchLanes(lanes("A"), patch([["Z", 0]]))).toBeNull();
  });
});

describe("applyDash", () => {
  const block = (data: Record<string, unknown>) => ({ "7d": { changed: Object.keys(data), data } });
  const at7d = (pairs: [string, string][]) => pairs.filter(([, r]) => r === "7d");

  test("a fetch under way, or a missing row, falls back to fetching", () => {
    const qc = new QueryClient();
    qc.setQueryData(qk.lanes("7d", LANE_CAP), lanes("A"));
    expect(at7d(applyDash(qc, block({ lanes: patch([["Z", 0]]) })))).toEqual([["lanes", "7d"]]);
    expect(qc.getQueryData(qk.lanes("7d", LANE_CAP))).toEqual(lanes("A"));

    void qc.fetchQuery({ queryKey: qk.summary("7d"), queryFn: () => new Promise(() => undefined) });
    expect(at7d(applyDash(qc, block({ summary: {} })))).toEqual([["summary", "7d"]]);
  });

  test("ranges the server left out are fetched when shown", () => {
    expect(applyDash(new QueryClient(), block({}))).toContainEqual(["lanes", "30d"]);
  });
});
