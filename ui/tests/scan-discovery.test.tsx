import { describe, expect, it } from "vitest";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { endpoints } from "@/api/endpoints";
import type { Discoveries } from "@/api/types";
import { ScanDiscoveries } from "@/components/ScanDiscoveries";
import ScanLaunchPage from "@/pages/ScanLaunchPage";
import { renderPage, serveApi } from "./support/page";

const item: Discoveries["items"][number] = {
  finding_id: null,
  title: "The amount may be negative",
  reason: "Nothing checks the lower bound.",
  cwe: 1284,
  path: "app/web.py",
  line: 12,
  source: "discovery",
  status: "model-suggested, verified by a second question to the model",
  verification: "confirmed",
};

async function card(reply: Discoveries) {
  await serveApi({ "GET /scans/scn_1/discoveries": reply });
  return renderPage(<ScanDiscoveries scanId="scn_1" />);
}

describe("issues the model suggested where no rule fired", () => {
  it("are listed as unconfirmed, with their place, their status and what was looked at", async () => {
    await card({ planned: 5, reviewed: 4, note: "They are not findings.", dropped: 2, items: [item, { ...item, line: 40, finding_id: "fnd_1" }] });
    expect(await screen.findByText("They are not findings.")).toBeTruthy();
    expect(screen.getByText("The model answered about 4 of the 5 functions chosen for it.")).toBeTruthy();
    expect(screen.getByText(/was not in the code the model was shown: 2\./)).toBeTruthy();
    const rows = within(screen.getByRole("table")).getAllByRole("row").slice(1);
    expect(rows).toHaveLength(2);
    expect(rows[0]!.textContent).toContain("app/web.py:12");
    expect(rows[0]!.textContent).toContain(item.status);
    expect(within(rows[0]!).queryByRole("link")).toBeNull();
    expect(within(rows[1]!).getByRole("link").getAttribute("href")).toBe("/findings/fnd_1");
  });

  it("say so when the model suggested nothing, and are not mentioned when discovery was off", async () => {
    const shown = await card({ planned: 5, reviewed: 5, note: "Note.", dropped: 0, items: [] });
    expect(await screen.findByText("This does not show that the code is free of other issues.")).toBeTruthy();
    shown.unmount();
    const { container } = await card({ planned: null, reviewed: null, note: "Note.", dropped: 0, items: [] });
    await waitFor(() => expect(container.querySelector("#scan-discoveries")).toBeNull());
  });
});

describe("the launch form", () => {
  it("leaves discovery off unless chosen, says what it discloses, and sends the choice", async () => {
    let sent: Record<string, unknown> | undefined;
    await serveApi();
    const project = (await endpoints.projects())[0]!;
    await serveApi({
      [`POST /projects/${project.id}/scans`]: (body: Record<string, unknown>) => {
        sent = body;
        return { id: "scn_9", status: "queued" };
      },
    });
    renderPage(<ScanLaunchPage />, `/projects/${project.id}/scan`, "/projects/:id/scan");
    const select = await screen.findByLabelText<HTMLSelectElement>("Look for issues no rule found");
    expect(select.value).toBe("0");
    expect(screen.getByText("Off: the model sees only the code of findings.")).toBeTruthy();
    fireEvent.change(select, { target: { value: "10" } });
    expect(screen.getByText(/Discloses more: a sanitised slice of up to 10 more functions/)).toBeTruthy();
    const start = screen.getByRole<HTMLButtonElement>("button", { name: "Start scan" });
    await waitFor(() => expect(start.disabled).toBe(false));
    fireEvent.click(start);
    await waitFor(() => expect(sent?.discovery_limit).toBe(10));
  });
});
