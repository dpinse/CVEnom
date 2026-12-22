import { cleanup, fireEvent, screen, waitFor } from "@testing-library/react";
import { HttpResponse, http } from "msw";
import { afterEach, beforeEach, describe, expect, test } from "vitest";
import type { WatchItem } from "../lib/types";
import { member, renderAt, server, setupMsw, signIn } from "../test/shell";
import Watchlist from "./Watchlist";

setupMsw();
afterEach(cleanup);

let rows: WatchItem[] = [];
let posted: unknown[] = [];
let followStatus = 201;
let alerts = { enabled: false, available: true };
const ms: WatchItem = {
  id: 4,
  vendor: "microsoft",
  product: "windows server",
  label: "Microsoft",
  exploited: 2,
  exploits: 5,
  new: 90,
  due: 1,
};
beforeEach(() => {
  rows = [];
  alerts = { enabled: false, available: true };
  posted = [];
  followStatus = 201;
  signIn(member);
  server.use(
    http.get("http://localhost/api/watchlist/alerts", () => HttpResponse.json(alerts)),
    http.put("http://localhost/api/watchlist/alerts", async ({ request }) => {
      alerts = { ...alerts, ...((await request.json()) as { enabled: boolean }) };
      return HttpResponse.json(alerts);
    }),
    http.get("http://localhost/api/watchlist", () => HttpResponse.json(rows)),
    http.get("http://localhost/api/vendors", ({ request }) => {
      const q = new URL(request.url).searchParams.get("q") ?? "";
      const all = [
        { vendor: "microsoft", label: "Microsoft", cves: 6457 },
        { vendor: "cisco", label: "Cisco", cves: 302 },
      ];
      return HttpResponse.json(all.filter((v) => v.vendor.includes(q)));
    }),
    http.post("http://localhost/api/watchlist", async ({ request }) => {
      posted.push(await request.json());
      if (followStatus !== 201) return HttpResponse.json({ error: "no_match" }, { status: followStatus });
      rows = [ms];
      return HttpResponse.json(ms, { status: 201 });
    }),
    http.delete("http://localhost/api/watchlist/4", () => {
      rows = [];
      return new HttpResponse(null, { status: 204 });
    }),
  );
});

describe("Watchlist", () => {
  test("find a vendor, follow one product, open its counts, unfollow", async () => {
    renderAt(<Watchlist />, "/watchlist");
    expect(await screen.findByText("You are not following any vendors yet.")).toBeInTheDocument();
    await screen.findByRole("button", { name: /Follow Cisco/ });
    fireEvent.change(screen.getByLabelText("Find a vendor"), { target: { value: "micro" } });
    await waitFor(() => expect(screen.queryByRole("button", { name: /Follow Cisco/ })).toBeNull());
    fireEvent.change(screen.getByLabelText(/Only this product/), { target: { value: " Windows Server " } });
    fireEvent.click(screen.getByRole("button", { name: /Follow Microsoft/ }));

    const count = await screen.findByRole("link", { name: "Microsoft, windows server: 2 Exploited, 30 days" });
    expect(posted).toEqual([{ vendor: "microsoft", product: "Windows Server" }]);
    expect(count).toHaveAttribute(
      "href",
      "/threats?vendor=microsoft&product=windows+server&status=exploited&added=month",
    );

    fireEvent.click(screen.getByRole("button", { name: "Unfollow Microsoft, windows server" }));
    expect(await screen.findByText("You are not following any vendors yet.")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Following" })).toHaveFocus();
  });

  test("exploited alerts: opt in and out; not offered when the server has no mail", async () => {
    renderAt(<Watchlist />, "/watchlist");
    const box = await screen.findByRole("checkbox", { name: /Email me as soon as/ });
    expect(box).not.toBeChecked();
    fireEvent.click(box);
    await waitFor(() => expect(alerts.enabled).toBe(true));
    await waitFor(() => expect(box).toBeEnabled());
    expect(box).toBeChecked();
    fireEvent.click(box);
    await waitFor(() => expect(alerts.enabled).toBe(false));
    cleanup();

    alerts = { enabled: false, available: false };
    renderAt(<Watchlist />, "/watchlist");
    await screen.findByText("You are not following any vendors yet.");
    await screen.findByRole("button", { name: /Follow Cisco/ });
    expect(screen.queryByRole("checkbox")).toBeNull();
  });

  test("a product nothing matches is explained", async () => {
    followStatus = 404;
    renderAt(<Watchlist />, "/watchlist");
    fireEvent.click(await screen.findByRole("button", { name: /Follow Cisco/ }));
    expect(await screen.findByText(/No recorded CVE matches that product/)).toBeInTheDocument();
  });
});
