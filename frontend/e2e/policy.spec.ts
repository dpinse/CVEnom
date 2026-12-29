import AxeBuilder from "@axe-core/playwright";
import { expect, loaded, test } from "./harness";

test("the footer opens each policy at the top of the page, with no serious axe violations", async ({ page }) => {
  await loaded(page);
  for (const name of ["Privacy policy", "Terms of service", "Accessibility", "Report a security problem"]) {
    await page.getByRole("navigation", { name: "Policies" }).getByRole("link", { name }).click();
    await expect(page.getByRole("heading", { level: 1, name })).toBeInViewport();
    const { violations } = await new AxeBuilder({ page }).analyze();
    expect(violations.filter((v) => v.impact === "serious" || v.impact === "critical")).toEqual([]);
  }
});

test("wide: the section list stays in view beside the text and marks the section being read", async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.goto("/privacy");
  const toc = page.getByRole("navigation", { name: "On this page" });
  await expect(toc.locator("[aria-current]")).toHaveText("The short version");
  await toc.getByRole("link", { name: "How long it is kept" }).click();
  const heading = page.getByRole("heading", { name: "How long it is kept" });
  await expect(heading).toBeInViewport();
  await expect(toc.locator("[aria-current]")).toHaveText("How long it is kept");
  await expect(toc.getByRole("link", { name: "The short version" })).toBeInViewport();
  const [t, h] = [(await toc.boundingBox())!, (await heading.boundingBox())!];
  expect(t.x + t.width).toBeLessThan(h.x);
  await page.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight));
  await expect(toc.locator("[aria-current]")).toHaveText("Contact");
});

test("narrow: the section list is collapsed, and following a link closes it at the section", async ({ page }) => {
  await page.setViewportSize({ width: 393, height: 852 });
  await page.goto("/privacy");
  const toc = page.getByRole("navigation", { name: "On this page" });
  const link = toc.getByRole("link", { name: "How long it is kept" });
  await expect(link).toBeHidden();
  await toc.getByText("On this page").click();
  await link.click();
  await expect(link).toBeHidden();
  await expect(page.getByRole("heading", { name: "How long it is kept" })).toBeInViewport();
});
