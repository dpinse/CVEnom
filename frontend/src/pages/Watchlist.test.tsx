import { cleanup, fireEvent, screen, waitFor } from "@testing-library/react";
import { HttpResponse, http } from "msw";
import { afterEach, beforeEach, describe, expect, test } from "vitest";
import type { FollowedCve, SoftwareItem, WatchItem } from "../lib/types";
import { member, renderAt, server, setupMsw, signIn } from "../test/shell";
import Watchlist from "./Watchlist";

setupMsw();
afterEach(cleanup);

let rows: WatchItem[] = [];
let posted: unknown[] = [];
let followStatus = 201;
let software: SoftwareItem[] = [];
let followed: FollowedCve[] = [];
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
  software = [];
  followed = [];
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
    http.get("http://localhost/api/software", () => HttpResponse.json(software)),
    http.get("http://localhost/api/watchlist/cves", () => HttpResponse.json(followed)),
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
  test("following and unfollowing show at once, without waiting for the list to reload", async () => {
    let loads = 0;
    server.use(
      http.get("http://localhost/api/watchlist", () =>
        loads++ === 0 ? HttpResponse.json([]) : new Promise<never>(() => {}),
      ),
    );
    renderAt(<Watchlist />, "/watchlist");
    fireEvent.click(await screen.findByRole("button", { name: /Follow Microsoft/ }));
    fireEvent.click(await screen.findByRole("button", { name: "Unfollow Microsoft, windows server" }));
    expect(await screen.findByText("You are not following any vendors yet.")).toBeInTheDocument();
    expect(loads).toBeGreaterThan(1);
  });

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
    // the examples are back for the next one
    expect(await screen.findByRole("button", { name: /Follow Cisco/ })).toBeInTheDocument();
    expect(screen.getByLabelText("Find a vendor")).toHaveValue("");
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

  test("software: a file is read in batches, listed with what affects it, and removed", async () => {
    const sent: { items: unknown[] }[] = [];
    const fortios = {
      id: 7,
      label: "Fortinet FortiOS",
      version: "7.4.4",
      affected: 48,
      unconfirmed: 3,
      exploited: 2,
      known: true,
    };
    server.use(
      http.post("http://localhost/api/software", async ({ request }) => {
        const body = (await request.json()) as { items: unknown[] };
        sent.push(body);
        software = [fortios, { ...fortios, id: 8, label: "Acme Typo", known: false }];
        return HttpResponse.json({ added: body.items.length, skipped: 0 });
      }),
      http.delete("http://localhost/api/software/7", () => {
        software = software.filter((s) => s.id !== 7);
        return new HttpResponse(null, { status: 204 });
      }),
    );
    renderAt(<Watchlist />, "/watchlist");
    await screen.findByText("No software listed yet.");
    const lines = Array.from({ length: 201 }, (_, i) => `Acme,Thing ${i},1.${i}`).join("\n");
    fireEvent.change(screen.getByLabelText(/CycloneDX JSON file/), { target: { files: [new File([lines], "a.csv")] } });
    expect(await screen.findByText("Added 201 products.")).toBeInTheDocument();
    expect(sent.map((b) => b.items.length)).toEqual([200, 1]);
    const link = await screen.findByRole("link", { name: "Fortinet FortiOS 7.4.4: 48 CVEs affecting it" });
    expect(link).toHaveAttribute("href", "/threats?software=7");
    expect(screen.getAllByText(/Check the spelling/)).toHaveLength(1);
    fireEvent.click(screen.getByRole("button", { name: "Remove Fortinet FortiOS 7.4.4" }));
    await waitFor(() => expect(screen.queryByText("Fortinet FortiOS")).toBeNull());

    fireEvent.change(screen.getByLabelText(/One per line/), { target: { value: "nonsense" } });
    fireEvent.click(screen.getByRole("button", { name: "Add products" }));
    expect(await screen.findByText(/No products found/)).toBeInTheDocument();
  });

  test("a followed CVE shows its state and can be unfollowed", async () => {
    followed = [
      {
        cve_id: "CVE-2026-1001",
        product: "Acme Gateway",
        summary: "s",
        cvss: 9.8,
        kev: true,
        kev_due: "2026-11-25",
        poc_badge: true,
        patch_available: null,
      },
    ];
    server.use(
      http.delete("http://localhost/api/watchlist/cves/CVE-2026-1001", () => {
        followed = [];
        return new HttpResponse(null, { status: 204 });
      }),
    );
    renderAt(<Watchlist />, "/watchlist");
    const link = await screen.findByRole("link", { name: "CVE-2026-1001" });
    expect(link).toHaveAttribute("href", "/threats/CVE-2026-1001");
    expect(link.closest("tr")).toHaveTextContent(/Acme Gateway9\.8 CriticalExploitedUnknown2026-11-25/);
    fireEvent.click(screen.getByRole("button", { name: "Unfollow CVE-2026-1001" }));
    expect(await screen.findByText("You are not following any CVEs yet.")).toBeInTheDocument();
    await waitFor(() => expect(screen.getByRole("heading", { name: "CVEs you follow" })).toHaveFocus());
  });

  test("a product nothing matches is explained", async () => {
    followStatus = 404;
    renderAt(<Watchlist />, "/watchlist");
    fireEvent.click(await screen.findByRole("button", { name: /Follow Cisco/ }));
    expect(await screen.findByText(/No recorded CVE matches that product/)).toBeInTheDocument();
  });
});
