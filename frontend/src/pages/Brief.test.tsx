import { cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { HttpResponse, http } from "msw";
import { afterEach, beforeEach, describe, expect, test } from "vitest";
import type { BriefEmail, BriefItem, BriefOut } from "../lib/types";
import { pick } from "../test/picker";
import { guest, item, member, renderAt, server, setupMsw, signIn } from "../test/shell";
import Brief from "./Brief";

setupMsw();
afterEach(cleanup);

const none = { total: 0, items: [] };
const row = (o: Partial<BriefItem>): BriefItem => ({
  ...item(),
  kev_due: null,
  reasons: [],
  follows: [],
  runs: [],
  ...o,
});
const brief = (o: Partial<BriefOut> = {}): BriefOut => ({
  since: "2026-12-21T18:00:00Z",
  generated_at: "2026-12-22T18:00:00Z",
  watching: 0,
  followed: none,
  vendors: none,
  exploited: none,
  exploits: none,
  due: none,
  stories: [],
  breaches: [],
  ...o,
});
let email: BriefEmail = { hour: null, tz: "UTC", available: false };
beforeEach(() => {
  email = { hour: null, tz: "UTC", available: false };
  server.use(http.get("http://localhost/api/brief/email", () => HttpResponse.json(email)));
});
const serve = (b: BriefOut) => server.use(http.get("http://localhost/api/brief", () => HttpResponse.json(b)));

describe("Brief", () => {
  test("a followed vendor's change says what happened and why it is shown", async () => {
    signIn(member);
    const at = new Date(Date.now() - 2 * 3600_000).toISOString();
    serve(
      brief({
        watching: 1,
        vendors: {
          total: 30,
          items: [
            row({
              follows: ["Microsoft"],
              runs: ["Microsoft Exchange 15.2"],
              reasons: [
                { kind: "kev_added", source: "CISA KEV", at },
                { kind: "kev_added", source: "VulnCheck KEV", at },
                { kind: "poc_published", source: "Metasploit", at },
              ],
            }),
          ],
        },
      }),
    );
    renderAt(<Brief />, "/brief");
    const link = await screen.findByTestId("brief-row");
    expect(link).toHaveAttribute("href", "/threats/CVE-2026-0001");
    expect(link).toHaveTextContent(
      "Added to CISA KEV · Public exploit published (Metasploit) 2 hours ago · You follow Microsoft · You run Microsoft Exchange 15.2",
    );
    expect(link).not.toHaveTextContent("VulnCheck");
    expect(screen.getByText("1 of 30")).toBeInTheDocument();
  });

  test("a followed CVE comes first and says a fix arrived; without changes there is no section", async () => {
    signIn(member);
    const at = new Date(Date.now() - 2 * 3600_000).toISOString();
    serve(
      brief({ followed: { total: 1, items: [row({ kev: false, reasons: [{ kind: "patched", source: "", at }] })] } }),
    );
    renderAt(<Brief />, "/brief");
    expect(await screen.findByTestId("brief-row")).toHaveTextContent("Fix now available 2 hours ago");
    expect(screen.getAllByRole("heading", { level: 2 })[0]).toHaveTextContent("CVEs you follow");
    cleanup();
    serve(brief());
    renderAt(<Brief />, "/brief");
    await screen.findByRole("heading", { name: "Newly exploited" });
    expect(screen.queryByRole("heading", { name: "CVEs you follow" })).toBeNull();
  });

  test("Mark as read sends the time of the brief on screen, then reloads it", async () => {
    signIn(member);
    serve(brief());
    let sent: unknown;
    server.use(
      http.post("http://localhost/api/brief/seen", async ({ request }) => {
        sent = await request.json();
        serve(brief({ since: "2026-12-22T18:00:00Z" }));
        return new HttpResponse(null, { status: 204 });
      }),
    );
    renderAt(<Brief />, "/brief");
    fireEvent.click(await screen.findByRole("button", { name: "Mark as read" }));
    expect(await screen.findByText(/Tue.* 22 Dec.* 18:00 UTC/)).toBeInTheDocument();
    expect(sent).toEqual({ until: "2026-12-22T18:00:00Z" });
  });

  test("the email time is saved with the browser's zone; hidden while the server has no mail", async () => {
    signIn(member);
    serve(brief());
    renderAt(<Brief />, "/brief");
    await screen.findByRole("button", { name: "Mark as read" });
    expect(screen.queryByRole("combobox", { name: "Email me the brief" })).toBeNull();
    cleanup();

    email = { ...email, available: true };
    let sent: unknown;
    server.use(
      http.put("http://localhost/api/brief/email", async ({ request }) => {
        sent = await request.json();
        return HttpResponse.json({ hour: 7, tz: "America/Toronto", available: true });
      }),
    );
    renderAt(<Brief />, "/brief");
    await screen.findByRole("combobox", { name: "Email me the brief" });
    await pick("Email me the brief", "Email at 07:00");
    expect(await screen.findByText("Every day, America/Toronto time")).toBeInTheDocument();
    expect(sent).toEqual({ hour: 7, tz: Intl.DateTimeFormat().resolvedOptions().timeZone });
  });

  test("a guest gets the general sections and a sign-in hint, no read marker", async () => {
    guest();
    serve(brief({ due: { total: 1, items: [row({ kev_due: "2026-12-24" })] } }));
    renderAt(<Brief />, "/brief");
    expect(await screen.findByText(/Patch by Thu.* 24 Dec/)).toBeInTheDocument();
    expect(screen.getByText(/Sign in to follow the vendors/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Mark as read" })).toBeNull();
  });

  test("stories and breaches open their story page; a failed load says so", async () => {
    guest();
    const url = "https://news.test/a?b=1&c=2";
    serve(
      brief({
        breaches: [
          {
            title: "Box data breach: 5 accounts",
            summary: "",
            url: "https://haveibeenpwned.com/Breach/Box",
            source: "Have I Been Pwned",
            published: "2026-12-21T18:00:00Z",
            cve_ids: [],
          },
        ],
        stories: [{ title: "A &amp; B", summary: "", url, source: "News", published: "", cve_ids: [], coverage: 4 }],
      }),
    );
    renderAt(<Brief />, "/brief");
    const link = await screen.findByRole("link", { name: /A & B/ });
    expect(link.getAttribute("href")).toBe(`/story?${new URLSearchParams({ url })}`);
    expect(screen.getByRole("link", { name: /Box data breach/ }).getAttribute("href")).toContain("/story?url=");
    expect(screen.getByText(/CC BY 4.0/)).toBeInTheDocument();
    expect(within(link).getByText(/4 articles/)).toBeInTheDocument();
    cleanup();
    server.use(http.get("http://localhost/api/brief", () => new HttpResponse(null, { status: 404 })));
    renderAt(<Brief />, "/brief");
    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("Could not load the brief"));
  });
});
