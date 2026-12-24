import { describe, expect, it, vi } from "vitest";
import { fireEvent, screen, waitFor } from "@testing-library/react";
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

describe("how many code findings the model reviews", () => {
  async function launch(review_limit: number | null) {
    const sent: Record<string, unknown>[] = [];
    await serveApi();
    const provider = (await endpoints.providers()).find((p) => p.id === "agentrouter")!;
    const settings = await endpoints.settings();
    const project = (await endpoints.projects())[0]!;
    await serveApi({
      "GET /settings": { ...settings, default_provider: "agentrouter" },
      "GET /providers": [{ ...provider, configured: true, review_limit }],
      [`POST /projects/${project.id}/scans`]: (body: Record<string, unknown>) => {
        sent.push(body);
        return { id: "scn_9", status: "queued" };
      },
    });
    renderPage(<ScanLaunchPage />, `/projects/${project.id}/scan`, "/projects/:id/scan");
    const select = await screen.findByLabelText<HTMLSelectElement>("Model review");
    return { sent, select };
  }
  const start = async () => {
    const button = screen.getByRole<HTMLButtonElement>("button", { name: "Start scan" });
    await waitFor(() => expect(button.disabled).toBe(false));
    fireEvent.click(button);
  };

  it("is every one for a hosted provider too, unless the user sets a limit", async () => {
    const { sent, select } = await launch(null);
    await waitFor(() => expect(select.selectedOptions[0]!.textContent).toBe("Every code finding (default)"));
    await start();
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).not.toHaveProperty("review_limit");
  });

  it("names the operator's limit and lets the user lift it", async () => {
    const { sent, select } = await launch(12);
    await waitFor(() =>
      expect(select.selectedOptions[0]!.textContent).toBe("The 12 most severe code findings (set for this server)"),
    );
    expect(screen.getByText(/The other code findings are not sent/)).toBeTruthy();
    fireEvent.change(select, { target: { value: "0" } });
    expect(screen.getByText(/the cost and the time are estimated/)).toBeTruthy();
    await start();
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]!.review_limit).toBe(0);
  });
});
