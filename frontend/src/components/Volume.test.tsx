import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";
import { afterEach, describe, expect, test } from "vitest";
import type { VolumeBucket, VolumeOut } from "../lib/types";
import { STACK, VolumeView, drillHref, niceTicks, volumeBars, xTickIndices } from "./Volume";

afterEach(cleanup);

const b = (i: number, crit: number, high: number, med: number, low: number, unscored = 0): VolumeBucket => ({
  start: `2026-10-${String(i + 1).padStart(2, "0")}T00:00:00Z`,
  crit,
  high,
  med,
  low,
  unscored,
});
const mk = (buckets: VolumeBucket[], o: Partial<VolumeOut> = {}): VolumeOut => ({
  range: "7d",
  unit: "day",
  buckets,
  total: buckets.reduce((s, x) => s + x.crit + x.high + x.med + x.low, 0),
  unscored: buckets.reduce((s, x) => s + x.unscored, 0),
  ...o,
});

function Where() {
  const l = useLocation();
  return <p data-testid="where">{l.pathname + l.search}</p>;
}
const renderView = (ui: React.ReactElement) =>
  render(
    <MemoryRouter initialEntries={["/"]}>
      <Routes>
        <Route path="/" element={ui} />
        <Route path="/threats" element={<Where />} />
      </Routes>
    </MemoryRouter>,
  );

describe("niceTicks / xTickIndices / drillHref", () => {
  test("nice 1/2/2.5/5 steps, top tick covers the max", () => {
    expect(niceTicks(0)).toEqual([0]);
    expect(niceTicks(7)).toEqual([0, 5, 10]);
    expect(niceTicks(90)).toEqual([0, 50, 100]);
    expect(niceTicks(120)).toEqual([0, 50, 100, 150]);
    expect(niceTicks(668)).toEqual([0, 250, 500, 750]);
    expect(niceTicks(8)).toEqual([0, 5, 10]); // no 2.5 steps under 10
    for (const m of [1, 3, 17, 333, 4999]) {
      const t = niceTicks(m);
      expect(t.at(-1)).toBeGreaterThanOrEqual(m);
      expect(t.length).toBeLessThanOrEqual(5);
    }
  });

  test("x ticks are equally spaced back from the latest bucket, which is always labelled", () => {
    expect(xTickIndices(3)).toEqual([0, 1, 2]);
    expect(xTickIndices(30)).toEqual([5, 11, 17, 23, 29]);
    // a week with room for every day labels every day (the old spread dropped one)
    expect(xTickIndices(7, 20)).toEqual([0, 1, 2, 3, 4, 5, 6]);
    // a week on a phone: every other day, ending today
    expect(xTickIndices(7, 5)).toEqual([0, 2, 4, 6]);
    expect(xTickIndices(1)).toEqual([0]);
    expect(xTickIndices(0)).toEqual([]);
  });

  test("drill link uses the UTC day, hours drill to their day", () => {
    expect(drillHref("2026-10-01T00:00:00Z")).toBe("/threats?published=2026-10-01");
    expect(drillHref("2026-10-01T13:00:00+00:00")).toBe("/threats?published=2026-10-01");
    expect(drillHref("garbage")).toBeNull();
  });
});

describe("volumeBars", () => {
  test("stacks unscored on top, then crit..low, heights proportional", () => {
    const bars = volumeBars([b(0, 1, 2, 3, 4), b(1, 5, 5, 5, 5, 10)], 1000, 110, 18);
    expect(STACK).toEqual(["unscored", "crit", "high", "med", "low"]);
    const full = bars[1];
    expect(full.segs.map((s) => s.key)).toEqual([...STACK]);
    const [uns, crit, high, med, low] = full.segs;
    expect(uns.y).toBeLessThan(crit.y);
    expect(crit.y).toBeLessThan(high.y);
    expect(high.y).toBeLessThan(med.y);
    expect(med.y).toBeLessThan(low.y);
    expect(low.y + low.height).toBeCloseTo(110 - 18);
    const sum = (i: number) => bars[i].segs.reduce((s, x) => s + x.height, 0);
    // max total 30 -> axis top 30 (step 10), so the tallest bar fills the plot
    expect(sum(1)).toBeCloseTo(110 - 18 - 4);
    expect(sum(0) / sum(1)).toBeCloseTo(10 / 30);
  });

  test("band padding is 0.55 under 15 buckets and 0.2 from 15", () => {
    const mkN = (n: number) =>
      volumeBars(
        Array.from({ length: n }, (_, i) => b(i, 1, 1, 1, 1)),
        1000,
        110,
        18,
      );
    const few = mkN(7);
    const many = mkN(30);
    expect(few[0].width / (few[1].x - few[0].x)).toBeCloseTo(0.45);
    expect(many[0].width / (many[1].x - many[0].x)).toBeCloseTo(0.8);
  });

  test("a bar wider than maxWidth is narrowed and centred in its band; the slot keeps the full band", () => {
    const wide = volumeBars([b(0, 1, 1, 1, 1), b(1, 1, 1, 1, 1)], 1000, 110, 18);
    const capped = volumeBars([b(0, 1, 1, 1, 1), b(1, 1, 1, 1, 1)], 1000, 110, 18, 20);
    expect(capped[0].width).toBe(20);
    expect(capped[0].x + 10).toBeCloseTo(wide[0].x + wide[0].width / 2);
    expect(capped[0].slotWidth).toBeCloseTo(capped[1].slotX - capped[0].slotX);
    expect(capped[0].slotX).toBeLessThanOrEqual(capped[0].x);
  });

  test("all-zero buckets give zero heights, no NaN", () => {
    const bars = volumeBars([b(0, 0, 0, 0, 0), b(1, 0, 0, 0, 0)], 1000, 110, 18);
    const nums = bars.flatMap((x) => [x.x, x.width, ...x.segs.flatMap((s) => [s.y, s.height])]);
    expect(nums.every(Number.isFinite)).toBe(true);
    expect(bars.flatMap((x) => x.segs).every((s) => s.height === 0)).toBe(true);
    expect(volumeBars([], 1000, 110, 18)).toEqual([]);
  });
});

describe("VolumeView", () => {
  test("heading, total including unscored, legend, y and x axis", () => {
    renderView(<VolumeView data={mk([b(0, 1, 1, 1, 1, 2), b(1, 1, 1, 1, 1)])} range="14d" />);
    expect(screen.getByRole("heading", { name: "New CVEs per day" })).toBeTruthy();
    expect(document.querySelector(".vol-total")).toHaveTextContent("10 in the last 14 days");
    for (const l of ["Critical", "High", "Medium", "Low", "Not scored yet"])
      expect(screen.getAllByText(l).length).toBeGreaterThan(0);
    expect(screen.getByRole("group", { name: /New CVEs per day, stacked by severity/ })).toBeTruthy();
    expect(screen.getByText("Oct 1", { selector: ".vol-axis span" })).toBeTruthy();
    expect(screen.getByText("Oct 2", { selector: ".vol-axis span" })).toBeTruthy();
    expect(screen.getByText("0", { selector: ".vol-y span" })).toBeTruthy();
    expect(screen.getByText("6", { selector: ".vol-y span" })).toBeTruthy();
  });

  test("heading says per hour for 24h, x ticks are clock times", () => {
    const hours = [0, 6, 12].map((h) => ({
      ...b(0, 1, 0, 0, 0),
      start: `2026-10-01T${String(h).padStart(2, "0")}:00:00Z`,
    }));
    renderView(<VolumeView data={mk(hours, { unit: "hour", range: "24h" })} range="24h" />);
    expect(screen.getByRole("heading", { name: "New CVEs per hour" })).toBeTruthy();
    expect(document.querySelector(".vol-total")).toHaveTextContent("3 in the last 24 hours");
    expect(screen.getByText("06:00", { selector: ".vol-axis span" })).toBeTruthy();
  });

  test("sr table has one row per bucket, with the unscored column", () => {
    renderView(<VolumeView data={mk([b(0, 1, 2, 3, 4, 5), b(1, 0, 0, 0, 9), b(2, 0, 0, 0, 0)])} />);
    const table = screen.getByRole("table");
    const rows = within(table).getAllByRole("row");
    expect(rows).toHaveLength(4);
    expect(
      within(table)
        .getAllByRole("columnheader")
        .map((h) => h.textContent),
    ).toEqual(["Start", "Critical", "High", "Medium", "Low", "Not scored yet"]);
    expect(
      within(rows[1])
        .getAllByRole("cell")
        .map((c) => c.textContent),
    ).toEqual(["1", "2", "3", "4", "5"]);
  });

  test("hover shows a readout with each count and the total", () => {
    renderView(<VolumeView data={mk([b(0, 1, 2, 3, 4, 5), b(1, 0, 0, 0, 1)])} />);
    const bars = screen.getAllByRole("button");
    fireEvent.mouseEnter(bars[0]);
    const tip = document.querySelector(".vol-tip") as HTMLElement;
    expect(within(tip).getByText("Oct 1")).toBeTruthy();
    expect(within(tip).getByText("Total").nextSibling?.textContent).toBe("15");
    expect(within(tip).getByText("Not scored yet").nextSibling?.textContent).toBe("5");
    fireEvent.mouseLeave(document.querySelector(".vol-area") as HTMLElement);
    expect(document.querySelector(".vol-tip")).toBeNull();
  });

  test("bars use a roving tabindex; arrows move focus, Enter drills in", () => {
    renderView(<VolumeView data={mk([b(0, 1, 0, 0, 0), b(1, 2, 0, 0, 0), b(2, 3, 0, 0, 0)])} />);
    const bars = screen.getAllByRole("button");
    expect(bars.map((x) => x.getAttribute("tabindex"))).toEqual(["-1", "-1", "0"]);
    expect(bars[0].getAttribute("aria-label")).toMatch(/^Oct 1: 1 CVEs\. Not scored yet 0, Critical 1/);
    bars[2].focus();
    fireEvent.keyDown(bars[2], { key: "ArrowLeft" });
    expect(document.activeElement).toBe(bars[1]);
    fireEvent.keyDown(bars[1], { key: "Home" });
    expect(document.activeElement).toBe(bars[0]);
    fireEvent.keyDown(bars[0], { key: "Enter" });
    expect(screen.getByTestId("where").textContent).toBe("/threats?published=2026-10-01");
  });

  test("click drills to the Threats page for that day", () => {
    renderView(<VolumeView data={mk([b(0, 1, 0, 0, 0), b(1, 2, 0, 0, 0)])} />);
    fireEvent.click(screen.getAllByRole("button")[1]);
    expect(screen.getByTestId("where").textContent).toBe("/threats?published=2026-10-02");
  });

  test("loading and error states", () => {
    const { rerender } = renderView(<VolumeView loading />);
    expect(screen.getByRole("status").getAttribute("aria-busy")).toBe("true");
    rerender(
      <MemoryRouter>
        <VolumeView error={new Error("x")} />
      </MemoryRouter>,
    );
    expect(screen.getByText("CVE volume is unavailable right now.")).toBeTruthy();
  });
});
