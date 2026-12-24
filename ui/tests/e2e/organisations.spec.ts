import { expect, test } from "@playwright/test";

test("two organisations show their own projects only", async ({ page }) => {
  const slug = `org-${Date.now()}`;
  await page.goto("/login");
  await page.getByLabel(/email or user ?name/i).fill("admin");
  await page.getByLabel(/^password$/i).fill("seeded-admin-password");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).not.toHaveURL(/\/login/);
  await page.goto("/admin/settings");
  await page.getByLabel("Name", { exact: true }).fill(slug);
  await page.getByLabel("Short name").fill(slug);
  await page.getByRole("button", { name: "Add organisation" }).click();
  await expect(page.getByRole("button", { name: `Members of ${slug}` })).toBeVisible();

  await page.goto("/projects");
  const own = await page.locator("table tbody tr").first().getByRole("link").first().innerText();
  await page.getByRole("button", { name: /^Organisation:/ }).click();
  await page.getByRole("option", { name: new RegExp(slug) }).click();
  await expect(page.getByRole("button", { name: `Organisation: ${slug}` })).toBeVisible();
  await page.getByRole("link", { name: "Projects" }).click();
  await expect(page.getByText(own, { exact: true })).toHaveCount(0);

  // A reload stays in the organisation; going back shows the first one's projects again.
  await page.reload();
  await expect(page.getByRole("button", { name: `Organisation: ${slug}` })).toBeVisible();
  await page.getByRole("button", { name: /^Organisation:/ }).click();
  await page.getByRole("option").filter({ hasNotText: slug }).first().click();
  await page.getByRole("link", { name: "Projects" }).click();
  await expect(page.getByText(own, { exact: true }).first()).toBeVisible();
});
