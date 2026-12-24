/**
 * Take the pictures of the README (docs/img) from the real dashboard: tools/e2e_server.py serves
 * the built pages over a scan of the KavachBank sample with the mock provider.
 *
 *   npm run build && npm run screenshots
 *
 * CHROMIUM_PATH names another browser than the one Playwright installs.
 */
import { spawn } from "node:child_process";
import { mkdirSync } from "node:fs";
import { chromium } from "@playwright/test";

const PORT = 8767;
const OUT = new URL("../../docs/img/", import.meta.url).pathname;
const server = spawn(
  "uv", ["run", "--no-sync", "--project", "..", "python", "../tools/e2e_server.py", "--port", String(PORT), "--ui-dir", "dist"],
  { stdio: ["ignore", "pipe", "inherit"], detached: true },
);
let info = "";
server.stdout.on("data", (chunk) => (info += chunk));

async function ready() {
  for (let i = 0; i < 240; i++) {
    const answer = await fetch(`http://127.0.0.1:${PORT}/api/v1/healthz`).catch(() => null);
    // The log goes to the same stream: the credentials are the one indented JSON object.
    if (answer?.ok) return JSON.parse(/^\{\n[\s\S]*?^\}$/m.exec(info)[0]);
    await new Promise((resolve) => setTimeout(resolve, 1000));
  }
  throw new Error("the test server did not start");
}

try {
  const { users } = await ready();
  mkdirSync(OUT, { recursive: true });
  const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH || undefined });
  const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
  await page.goto(`http://127.0.0.1:${PORT}/login`);
  await page.getByLabel(/email or user ?name/i).fill(users.admin.username);
  await page.getByLabel(/^password$/i).fill(users.admin.password);
  await page.getByRole("button", { name: "Sign in" }).click();
  // The heading and the address tell that the page itself is open, not the one before it.
  for (const [name, link, address] of [
    ["overview", "Overview", /\/(overview)?$/],
    ["inspect", "Privacy Inspect", /\/privacy\/inspect\/.+\/\d+/],
  ]) {
    await page.getByRole("link", { name: link }).first().click();
    await page.waitForURL(address);
    await page.getByRole("heading", { level: 1, name: link }).waitFor();
    await page.locator(".skel").first().waitFor({ state: "detached" });
    await page.waitForLoadState("networkidle");
    await page.waitForTimeout(1000); // the charts draw themselves in
    await page.screenshot({ path: `${OUT}dashboard-${name}.png` });
  }
  await browser.close();
} finally {
  process.kill(-server.pid);
}
