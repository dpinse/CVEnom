import { cleanup, screen, within } from "@testing-library/react";
import { HttpResponse, http } from "msw";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { POLICIES } from "../lib/policies";
import { __resetBootstrapForTests } from "../lib/useAuth";
import { AppRoutes } from "../routes";
import { guest, handlers, renderAt, server, setupMsw } from "../test/shell";

vi.mock("../lib/live", () => ({ useLiveUpdates: () => ({ status: "live", lastUpdated: null }) }));

setupMsw();
// not stubGlobal: undoing that would also undo setupMsw's fetch
beforeEach(() => void vi.spyOn(window, "scrollTo").mockImplementation(() => {}));
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  __resetBootstrapForTests();
});

test.each(POLICIES)(
  "a guest on a private server can read /$key, and the jump links resolve",
  async ({ key, title }) => {
    handlers({ publicRead: false });
    guest();
    renderAt(<AppRoutes />, `/${key}`);
    expect(await screen.findByRole("heading", { level: 1, name: title })).toBeInTheDocument();
    expect(document.title).toBe(`${title} | CVEnom`);
    for (const a of within(screen.getByRole("navigation", { name: "On this page" })).getAllByRole("link"))
      expect(document.getElementById(a.getAttribute("href")!.slice(1))).toHaveTextContent(a.textContent!);
    expect(screen.getAllByText(/the site administrator/).length).toBeGreaterThan(0);
    const footer = screen.getByRole("navigation", { name: "Policies" });
    expect(within(footer).getByRole("link", { name: title })).toHaveAttribute("aria-current", "page");
  },
);

test("the configured operator and contact address are shown", async () => {
  handlers();
  server.use(
    http.get("http://localhost/api/health", () =>
      HttpResponse.json({
        status: "ok",
        public_read: true,
        operator_name: "Example Ltd",
        contact_email: "security@example.com",
      }),
    ),
  );
  guest();
  renderAt(<AppRoutes />, "/privacy");
  const links = await screen.findAllByRole("link", { name: "security@example.com" });
  expect(links[0]).toHaveAttribute("href", "mailto:security@example.com");
  expect(screen.getByText(/run by Example Ltd/)).toBeInTheDocument();
});
