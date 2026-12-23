import { afterEach, describe, expect, it, vi } from "vitest";

/** `env.ts` as a build with these settings evaluates it, on a page opened with `?mock`. */
async function envOf(build: { PROD: boolean; VITE_MOCK?: string }) {
  vi.resetModules();
  vi.stubEnv("PROD", build.PROD);
  vi.stubEnv("VITE_MOCK", build.VITE_MOCK ?? "");
  window.history.replaceState(null, "", "/login?mock");
  return import("@/lib/env");
}

describe("mock mode", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.resetModules();
    window.sessionStorage.clear();
    window.history.replaceState(null, "", "/");
  });

  it("does not exist in the dashboard a server delivers, whatever the address says", async () => {
    window.sessionStorage.setItem("ck-mock", "1");
    const env = await envOf({ PROD: true });
    expect(env.isMockMode()).toBe(false);
    expect(env.SAMPLE_ADMIN).toBeNull();
    expect(env.HOSTED_PREVIEW).toBe(false);
  });

  it("runs in the hosted preview, which says so, and on the development server", async () => {
    const preview = await envOf({ PROD: true, VITE_MOCK: "1" });
    expect([preview.isMockMode(), preview.HOSTED_PREVIEW]).toEqual([true, true]);
    const development = await envOf({ PROD: false });
    expect([development.isMockMode(), development.HOSTED_PREVIEW]).toEqual([true, false]);
  });
});
