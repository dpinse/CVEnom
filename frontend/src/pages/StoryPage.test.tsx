import { cleanup, screen, within } from "@testing-library/react";
import { HttpResponse, http } from "msw";
import { afterEach, expect, test } from "vitest";
import type { CoverageOut, StoryItem } from "../lib/types";
import { renderAt, server, setupMsw } from "../test/shell";
import StoryPage from "./StoryPage";

setupMsw({ ready: true });
afterEach(cleanup);

const art = (n: number, day: string, source: string): StoryItem => ({
  title: `Take ${n} &amp; more`,
  summary: "",
  url: `https://news.test/${n}`,
  source,
  published: `2026-12-${day}T10:00:00Z`,
  cve_ids: [],
});
const at = "/story?url=https%3A%2F%2Fnews.test%2F1";

test("articles and CVE events are merged by date", async () => {
  const body: CoverageOut = {
    story: { ...art(1, "10", "A"), details: {} },
    articles: [art(2, "08", "B"), art(3, "12", "A")],
    cves: [{ cve_id: "CVE-2026-0001", cvss: 9.8, kev: true, epss_percentile: null, product: "Acme" }],
    events: [{ cve_id: "CVE-2026-0001", kind: "kev_added", at: "2026-12-09T00:00:00Z" }],
  };
  server.use(http.get("http://localhost/api/coverage", () => HttpResponse.json(body)));
  renderAt(<StoryPage />, at);
  expect(await screen.findByRole("heading", { level: 1, name: "Take 1 & more" })).toBeInTheDocument();
  expect(screen.getByText("3 articles from 2 sources")).toBeInTheDocument();
  const rows = within(screen.getAllByRole("list").at(-1)!).getAllByRole("listitem");
  expect(rows.map((r) => r.textContent)).toEqual([
    "8 DecTake 2 & moreB",
    "9 DecCVE-2026-0001 added to the known exploited list",
    "10 DecTake 1 & moreA",
    "12 DecTake 3 & moreA",
  ]);
});

test("a missing story and an unsafe link both read as not found", async () => {
  server.use(
    http.get("http://localhost/api/coverage", () => HttpResponse.json({ error: "not_found" }, { status: 404 })),
  );
  renderAt(<StoryPage />, at);
  expect(await screen.findByText(/Story not found/)).toBeInTheDocument();
  cleanup();
  renderAt(<StoryPage />, "/story?url=javascript%3Aalert(1)");
  expect(await screen.findByText(/Story not found/)).toBeInTheDocument();
});
