import { fireEvent, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { endpoints } from "@/api/endpoints";
import { reviewRequest } from "@/lib/egress";
import ScanLaunchPage from "@/pages/ScanLaunchPage";
import SettingsPage from "@/pages/SettingsPage";
import { renderPage, serveApi } from "./support/page";

const own = { provider: "house", name: "House model", model: "qwen", routing: "by_level" as const };

describe("the model on the client's own network", () => {
  it("is the only one an L0 scan is started with, and no model without one", () => {
    const chosen = { provider: "vendor", model: "m", dryRun: false };
    expect(reviewRequest("L0", own, chosen)).toEqual({ provider: "house", model: undefined, send: true });
    expect(reviewRequest("L0", null, chosen)).toEqual({ provider: "none", model: undefined, send: false });
    expect(reviewRequest("L3", own, chosen)).toEqual({ provider: "vendor", model: "m", send: true });
  });

  it("reviews an L0 scan that is started from the form", async () => {
    const sent: Record<string, unknown>[] = [];
    await serveApi();
    const selection = await endpoints.providerSelection();
    const project = (await endpoints.projects())[0]!;
    await serveApi({
      "GET /providers/selection": { ...selection, local: own },
      [`POST /projects/${project.id}/scans`]: (body: Record<string, unknown>) => (sent.push(body), { id: "scn_9", status: "queued" }),
    });
    renderPage(<ScanLaunchPage />, `/projects/${project.id}/scan?level=L0`, "/projects/:id/scan");
    await screen.findByText(/House model, the model on your own network/);
    const button = screen.getByRole<HTMLButtonElement>("button", { name: "Start scan" });
    await waitFor(() => expect(button.disabled).toBe(false));
    fireEvent.click(button);
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).toMatchObject({ privacy_level: "L0", provider: "house", send: true });
  });

  it("is chosen in the server settings, with what it reviews", async () => {
    const sent: Record<string, unknown>[] = [];
    await serveApi();
    const settings = await endpoints.settings();
    const [first] = await endpoints.providers();
    await serveApi({
      "GET /settings": { ...settings, report_title: "Review", classification: "Internal" },
      "GET /providers": [
        { ...first!, id: "vendor", name: "Vendor", local: false, configured: true },
        { ...first!, id: "house", name: "House model", local: true, configured: true },
      ],
      "PUT /settings": (body: Record<string, unknown>) => (sent.push(body), { ...settings, ...body }),
    });
    renderPage(<SettingsPage />, "/settings");
    const model = await screen.findByLabelText<HTMLSelectElement>("Model on your own network");
    await waitFor(() => expect([...model.options].map((o) => o.value)).toEqual(["", "house"]));
    expect(screen.queryByLabelText("What that model reviews")).toBeNull();
    fireEvent.change(model, { target: { value: "house" } });
    fireEvent.change(screen.getByLabelText("What that model reviews"), { target: { value: "local_first" } });
    fireEvent.click(screen.getByRole("button", { name: "Save defaults" }));
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).toMatchObject({ local_provider: "house", local_routing: "local_first" });
  });
});
