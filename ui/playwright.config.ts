import { defineConfig, devices } from "@playwright/test";

/**
 * End-to-end tests against a seeded server (tools/seed_demo_server.py) serving the built
 * dashboard. Run `npm run build`, then `npm run e2e`. The browser comes from
 * `npx playwright install chromium`.
 */
const PORT = Number(process.env.E2E_PORT ?? 8765);

export default defineConfig({
  testDir: "./tests/e2e",
  timeout: 60_000,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? "list" : [["list"]],
  use: { baseURL: `http://127.0.0.1:${PORT}`, trace: "retain-on-failure" },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: {
    command: `uv run --project .. python ../tools/seed_demo_server.py --port ${PORT} --ui-dir dist`,
    url: `http://127.0.0.1:${PORT}/api/v1/healthz`,
    timeout: 180_000,
    // providers.spec.ts runs a model server on this machine and adds it as a provider.
    env: { CODEKAVACH_PRIVACY__EGRESS__PROVIDER_HOST_ALLOWLIST: '["127.0.0.1"]' },
    reuseExistingServer: !process.env.CI,
  },
});
