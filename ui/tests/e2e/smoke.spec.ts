import { expect, test, type Page } from "@playwright/test";

/** Test credentials printed by tools/e2e_server.py. */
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

test("the session outlives a reload and a new tab, and no script can read it", async ({ page, context }) => {
  await signIn(page, "admin");
  await expect(page.getByRole("navigation")).toBeVisible();
  const readable = await page.evaluate(() => JSON.stringify([{ ...sessionStorage }, { ...localStorage }, document.cookie]));
  const session = (await context.cookies()).find((c) => c.name === "ck_session")!;
  expect(session.httpOnly).toBe(true);
  expect(session.expires).toBe(-1); // it ends with the browser: nobody asked to stay signed in
  expect(readable).not.toContain(session.value);
  await page.reload();
  await expect(page.getByRole("navigation")).toBeVisible();
  const second = await context.newPage();
  await second.goto("/findings");
  await expect(second.getByRole("navigation")).toBeVisible();
  await second.getByRole("button", { name: /admin/i }).first().click();
  await second.getByRole("menuitem", { name: "Sign out" }).click();
  await expect(page).toHaveURL(/\/login/);
});

test("every page keeps to the content policy, and the report preview shows the report", async ({ page }) => {
  const broken: string[] = [];
  page.on("console", (m) => {
    if (/content security policy|refused to/i.test(m.text())) broken.push(m.text());
  });
  await signIn(page, "admin");
  await expect(page.getByRole("navigation")).toBeVisible();
  for (const path of ["/", "/projects", "/findings", "/trends", "/scans", "/privacy", "/privacy/ledger", "/privacy/policy", "/providers", "/evaluation", "/admin", "/settings", "/integrations", "/how-it-works"]) {
    await page.goto(path);
    await expect(page.getByRole("navigation")).toBeVisible();
    await page.waitForLoadState("networkidle");
  }
  await page.goto("/reports");
  await page.getByRole("button", { name: "Open full HTML report" }).click();
  const report = page.frameLocator("iframe");
  await expect(report.getByRole("heading").first()).toBeVisible({ timeout: 60_000 });
  // Its own styles apply, and the controls that need its script are not offered.
  await expect(report.locator("#ck-print")).toBeHidden();
  expect(await report.locator(".topbar").evaluate((e) => getComputedStyle(e).position)).toBe("sticky");
  expect(broken).toEqual([]);
});
