import type { Page, Route } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import { CVE_ID, expect, test } from "./harness";

/**
 * Phone width (iPhone 15 portrait): no page may scroll sideways or put anything past the screen edge.
 * Guards the regressions fixed for the PWA: admin tables stretching the page, and the account menu
 * opening off the left edge once the command bar wraps. Tables stack into cards; only the tab strip scrolls.
 */
test.use({ viewport: { width: 393, height: 852 } });

const json = (route: Route, body: unknown) =>
  route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(body) });
const user = (id: number, email: string, role = "member") => ({
  id,
  email,
  role,
  is_active: true,
  created_at: "2026-10-01T00:00:00Z",
  active_sessions: 2,
  mfa_enabled: true,
});

/** Signed in as an admin with long addresses, so every table and the account menu have something to overflow with. */
async function signedInAdmin(page: Page) {
  await page.route("**/api/auth/refresh", (r) => json(r, { access_token: "t", token_type: "bearer", expires_in: 900 }));
  await page.route("**/api/auth/me", (r) =>
    json(r, { id: 1, email: "a.very.long.admin.address@subsidiary.example.com", role: "admin" }),
  );
  await page.route("**/api/auth/users", (r) =>
    json(r, [user(1, "admin@example.test", "admin"), user(2, "a.very.long.analyst.name@subsidiary.example.com")]),
  );
  await page.route("**/api/auth/invites", (r) =>
    json(r, [
      {
        id: 1,
        email: "new.hire@example.com",
        role: "member",
        purpose: "invite",
        expires_at: "2027-01-01T00:00:00Z",
        created_at: "2026-11-05T00:00:00Z",
        created_by: 1,
      },
    ]),
  );
  await page.route("**/api/auth/sessions", (r) =>
    json(r, [
      {
        id: "s1",
        user_agent: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
        ip: "2001:db8:1234:5678:9abc:def0:1234:5678",
        created_at: "2026-11-01T00:00:00Z",
        last_used_at: "2026-12-21T00:00:00Z",
        current: true,
      },
    ]),
  );
  await page.route("**/api/auth/mfa", (r) =>
    json(r, { enabled: true, enrolled_at: null, recovery_codes_remaining: 10 }),
  );
  await page.route("**/api/vendors*", (r) => json(r, [{ vendor: "cisco", label: "Cisco", cves: 302 }]));
  await page.route("**/api/brief/email", (r) =>
    json(r, { hour: 7, tz: "America/Argentina/Buenos_Aires", available: true }),
  );
  await page.route("**/api/software", (r) =>
    json(r, [
      {
        id: 1,
        label: "Palo Alto Networks PAN-OS",
        version: "11.1.6-h10",
        affected: 10,
        unconfirmed: 2,
        exploited: 1,
        known: false,
      },
    ]),
  );
  await page.route("**/api/watchlist/alerts", (r) => json(r, { enabled: true, available: true }));
  await page.route("**/api/watchlist/cves", (r) =>
    json(r, [
      {
        cve_id: "CVE-2026-1001",
        product: "Palo Alto Networks PAN-OS GlobalProtect gateway and portal",
        summary: "",
        cvss: 9.8,
        kev: true,
        kev_due: "2026-11-25",
        poc_badge: true,
        patch_available: true,
      },
    ]),
  );
  await page.route("**/api/watchlist", (r) =>
    json(r, [
      {
        id: 1,
        vendor: "paloaltonetworks",
        product: "",
        label: "Palo Alto Networks",
        exploited: 1,
        exploits: 1,
        new: 12,
        due: 0,
      },
    ]),
  );
  await page.route("**/api/alerts/rules", (r) => json(r, []));
  await page.route("**/api/alerts/deliveries*", (r) =>
    json(r, {
      items: [
        {
          id: 1,
          rule_id: 1,
          recipient_id: 10,
          channel: "email",
          cve_id: "CVE-2026-11111",
          status: "failed",
          attempts: 3,
          last_error: "SMTP 550 mailbox unavailable for recipient",
          created_at: "2026-11-05T00:00:00Z",
          sent_at: null,
          next_attempt_at: null,
        },
      ],
      page: 1,
      page_size: 50,
      total: 1,
    }),
  );
}

/** Everything visible lies inside the viewport, and the page itself cannot scroll sideways. */
async function expectFitsWidth(page: Page) {
  const r = await page.evaluate(() => {
    const w = document.documentElement.clientWidth;
    const outside = Array.from(document.querySelectorAll("body *"))
      .filter((e) => {
        const b = e.getBoundingClientRect();
        // scrolling containers and the map clip their own contents; sr-only is clipped by design
        if (b.width === 0 || e.closest(".htabs, .maplibregl-map, .sr-only")) return false;
        return b.right > w + 1 || b.left < -1;
      })
      .map((e) => `${e.tagName.toLowerCase()}.${e.getAttribute("class") ?? ""}`);
    return { scroll: document.documentElement.scrollWidth, w, outside: outside.slice(0, 5) };
  });
  expect(r.outside).toEqual([]);
  expect(r.scroll).toBe(r.w);
}

const PAGES: [string, string, string][] = [
  ["dashboard", "/", "Exploited now"],
  ["threats", "/threats", "Threats"],
  ["threat page", `/threats/${CVE_ID}`, "Timeline"],
  ["brief", "/brief", "Daily brief"],
  ["story", "/story?url=https%3A%2F%2Fnews.example%2F1", "Timeline"],
  ["watchlist", "/watchlist", "Watchlist"],
  ["users", "/admin/users", "Users"],
  ["invites", "/admin/invites", "Invites"],
  ["alert rules", "/admin/alerts", "Alert rules"],
  ["sessions", "/account/sessions", "Sessions"],
  ["change password", "/account/password", "Change password"],
  ["two-factor", "/account/two-factor", "Two-factor authentication"],
  ["privacy policy", "/privacy", "Privacy policy"],
];

for (const [name, path, heading] of PAGES) {
  test(`phone width: ${name} fits the screen`, async ({ page }) => {
    await signedInAdmin(page);
    await page.goto(path);
    await expect(page.getByRole("heading", { name: heading }).first()).toBeVisible();
    await page.waitForLoadState("networkidle");
    await expectFitsWidth(page);
  });
}

test("phone width: the account menu opens on screen", async ({ page }) => {
  await signedInAdmin(page);
  // the dashboard: its range control wraps the account button to the left edge of a second row
  await page.goto("/");
  await page.getByRole("button", { name: /a\.very\.long\.admin/ }).click();
  const menu = page.getByRole("navigation", { name: "Account" });
  await expect(menu.getByText("a.very.long.admin.address@subsidiary.example.com")).toBeVisible();
  await expectFitsWidth(page);
});

// Real feeds carry URLs and build strings with nowhere to break; the fixtures do not.
for (const [name, path] of [
  ["brief", "/brief"],
  ["story", "/story?url=https%3A%2F%2Fnews.example%2F1"],
  ["threat page", `/threats/${CVE_ID}`],
] as const) {
  test(`phone width: ${name} wraps text that has no spaces`, async ({ page }) => {
    await signedInAdmin(page);
    const long = "unbroken_".repeat(20);
    const keys = /^(title|summary|product|description|version|fixed)$/;
    // the harness mock answers; this only lengthens the text in its answer
    await page.addInitScript(
      ({ long, keys }) => {
        const re = new RegExp(keys);
        const original = JSON.parse;
        JSON.parse = (text: string) =>
          original(text, (k, v) => (re.test(k) && typeof v === "string" ? `${v} ${long}` : v));
      },
      { long, keys: keys.source },
    );
    await page.goto(path);
    await expect(page.getByText(/unbroken_unbroken_/).first()).toBeVisible();
    await expectFitsWidth(page);
  });
}

test("phone width: form fields are at least 16px, so iOS does not zoom the page", async ({ page }) => {
  await signedInAdmin(page);
  for (const path of ["/threats", "/admin/invites", "/account/password"]) {
    await page.goto(path);
    const fields = page.locator("main").locator("input, select, textarea");
    await expect(fields.first()).toBeVisible();
    const sizes = await fields.evaluateAll((els) => els.map((e) => parseFloat(getComputedStyle(e).fontSize)));
    expect(Math.min(...sizes)).toBeGreaterThanOrEqual(16);
  }
});

test("phone width: the main nav is a tab bar at the bottom that covers no content", async ({ page }) => {
  await signedInAdmin(page);
  await page.goto("/brief");
  const nav = page.getByRole("navigation", { name: "Main" });
  await expect(nav.getByRole("link", { name: "Watchlist" })).toBeVisible();
  const last = page.locator(".brief-list li").last();
  await expect(last).toBeVisible();
  await page.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight));
  const bar = (await nav.boundingBox())!;
  expect(Math.round(bar.y + bar.height)).toBe(852);
  const row = (await last.boundingBox())!;
  expect(row.y + row.height).toBeLessThanOrEqual(bar.y);
  const policy = (await page.getByRole("link", { name: "Report a security problem" }).boundingBox())!;
  expect(policy.y + policy.height).toBeLessThanOrEqual(bar.y);
});

test("axe: no serious or critical violations on the watchlist and software page", async ({ page }) => {
  await signedInAdmin(page);
  await page.goto("/watchlist");
  await expect(page.getByRole("button", { name: /^Remove Palo Alto/ })).toBeVisible();
  const { violations } = await new AxeBuilder({ page }).analyze();
  expect(violations.filter((v) => v.impact === "serious" || v.impact === "critical")).toEqual([]);
});

for (const colorScheme of ["light", "dark"] as const) {
  test(`axe: no serious or critical violations on settings with the delete form open (${colorScheme})`, async ({
    page,
  }) => {
    await page.emulateMedia({ colorScheme });
    await signedInAdmin(page);
    await page.goto("/account/delete");
    await page.getByRole("button", { name: "Delete account" }).click();
    await expect(page.getByLabel("Enter your password to confirm")).toBeFocused();
    await expectFitsWidth(page);
    const { violations } = await new AxeBuilder({ page }).analyze();
    expect(violations.filter((v) => v.impact === "serious" || v.impact === "critical")).toEqual([]);
  });
}
