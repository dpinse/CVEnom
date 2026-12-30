import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, test } from "vitest";
import { EpssHistory } from "./EpssHistory";

const NOW = Date.parse("2026-12-29T12:00:00Z");
const points = [
  { day: "2026-01-01", score: 0.02 },
  { day: "2026-06-16", score: 0.4 },
  { day: "2026-10-01", score: 0.1 },
];

describe("EpssHistory", () => {
  test("draws a step per change up to today, and says what a model change is", () => {
    const { container } = render(<EpssHistory points={points} modelChanges={["2026-06-16"]} current={0.1} now={NOW} />);
    expect(screen.getByRole("heading", { name: "EPSS over time" })).toBeInTheDocument();
    expect(screen.getByText(/10\.0% now\. Highest since Jan 1, 2026: 40\.0% on Jun 16, 2026\./)).toBeInTheDocument();
    const d = container.querySelector(".epss-line")!.getAttribute("d")!;
    expect(d.match(/H/g)).toHaveLength(3);
    expect(d).toMatch(/H1000$/);
    expect(d).not.toContain("NaN");
    expect(container.querySelectorAll(".epss-model")).toHaveLength(1);
    expect(screen.getByText(/changed its scoring model around Jun 16, 2026/)).toBeInTheDocument();
    expect(within(screen.getByRole("table")).getAllByRole("row")).toHaveLength(4);
  });
  test("arrow keys step through the changes", () => {
    const { container } = render(<EpssHistory points={points} modelChanges={[]} current={0.1} now={NOW} />);
    const chart = screen.getByRole("slider");
    fireEvent.keyDown(chart, { key: "ArrowLeft" });
    expect(chart).toHaveAttribute("aria-valuetext", "40.0% from Jun 16, 2026");
    expect(container.querySelector(".vol-tip")).toHaveTextContent("40.0%from Jun 16, 2026");
    fireEvent.keyDown(chart, { key: "Home" });
    fireEvent.keyDown(chart, { key: "ArrowLeft" });
    expect(chart).toHaveAttribute("aria-valuetext", "2.0% from Jan 1, 2026");
  });
  test("no chart without a change to show", () => {
    const { container } = render(
      <EpssHistory points={points.slice(0, 1)} modelChanges={[]} current={0.02} now={NOW} />,
    );
    expect(container).toBeEmptyDOMElement();
  });
});
