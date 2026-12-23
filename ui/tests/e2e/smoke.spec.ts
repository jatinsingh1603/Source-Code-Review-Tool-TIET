import { expect, test, type Page } from "@playwright/test";

/** Demo credentials printed by tools/seed_demo_server.py. */
const USERS = {
  admin: "seeded-admin-password",
  auditor: "kavach-auditor",
  developer: "kavach-developer",
  viewer: "kavach-viewer",
} as const;

async function signIn(page: Page, user: keyof typeof USERS, password: string = USERS[user]) {
  await page.goto("/login");
  await page.getByLabel(/email or user ?name/i).fill(user);
  await page.getByLabel(/^password$/i).fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
}

test("an admin signs in, sees the shell and the trends, and signs out", async ({ page }) => {
  await signIn(page, "admin");
  await expect(page).not.toHaveURL(/\/login/);
  await expect(page.getByRole("navigation")).toBeVisible();
  await page.getByRole("link", { name: "Trends" }).click();
  await expect(page.getByRole("heading", { name: "Trends" })).toBeVisible();
  await expect(page.getByRole("img", { name: /Posture score/ }).or(page.getByText(/Two completed scans/))).toBeVisible();
  await page.getByRole("button", { name: /admin/i }).first().click();
  await page.getByRole("menuitem", { name: "Sign out" }).click();
  await expect(page).toHaveURL(/\/login/);
});

test("a wrong password is refused and keeps the user on the login page", async ({ page }) => {
  await signIn(page, "admin", "not-the-password");
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page).toHaveURL(/\/login/);
});

test("a viewer has no privacy pages and the API refuses them", async ({ page }) => {
  await signIn(page, "viewer");
  await expect(page).not.toHaveURL(/\/login/);
  await expect(page.getByRole("link", { name: "Egress Ledger" })).toHaveCount(0);
  const status = await page.evaluate(async () => (await fetch("/api/v1/providers/usage?month=2026-12")).status);
  expect(status).toBe(403);
});

test("the API's browser session needs the CSRF token to change anything", async ({ page }) => {
  await signIn(page, "developer");
  await expect(page).not.toHaveURL(/\/login/);
  const refused = await page.evaluate(async () =>
    (await fetch("/api/v1/projects", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name: "x", source: { type: "upload" } }) })).status,
  );
  expect(refused).toBe(403);
});

test("a link cannot put sample data on the address of a real server", async ({ page }) => {
  await page.goto("/login?mock");
  await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();
  await expect(page.getByText(/sample data/i)).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Explore the preview" })).toHaveCount(0);
});
