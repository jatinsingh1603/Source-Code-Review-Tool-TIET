import { describe, expect, it, vi } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import { endpoints } from "@/api/endpoints";
import ScanLaunchPage from "@/pages/ScanLaunchPage";
import { renderPage, serveApi } from "./support/page";

/** The model a new scan starts with when the server's default is "model-of-the-server". */
async function modelFor(sealed_key: "set" | null): Promise<string> {
  await serveApi();
  const provider = (await endpoints.providers()).find((p) => p.id === "agentrouter")!;
  const settings = await endpoints.settings();
  const project = (await endpoints.projects())[0]!;
  await serveApi({
    "GET /settings": { ...settings, default_provider: "agentrouter", default_model: "model-of-the-server" },
    "GET /providers": [
      {
        ...provider,
        sealed_key,
        default_model: "model-of-the-organisation",
        models: ["model-of-the-organisation", "model-of-the-server"],
      },
    ],
  });
  renderPage(<ScanLaunchPage />, `/projects/${project.id}/scan`, "/projects/:id/scan");
  const select = await vi.waitFor(() => screen.getByLabelText<HTMLSelectElement>("Model"));
  await waitFor(() => expect(select.value).not.toBe(""));
  return select.value;
}

describe("the model a new scan starts with", () => {
  it("is the one saved with the organisation's own key, not the server's default", async () => {
    expect(await modelFor("set")).toBe("model-of-the-organisation");
  });

  it("is the server's default when the server's key is used", async () => {
    expect(await modelFor(null)).toBe("model-of-the-server");
  });
});
