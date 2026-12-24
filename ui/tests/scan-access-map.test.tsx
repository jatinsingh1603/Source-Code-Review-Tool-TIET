import { describe, expect, it } from "vitest";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import type { AccessMap } from "@/api/types";
import { ScanAccessMap } from "@/components/ScanAccessMap";
import { renderPage, serveApi } from "./support/page";

const guarded: AccessMap["routes"][number] = {
  method: "GET",
  route: "/crates/:id",
  handler: "showCrate",
  path: "src/crates.js",
  line: 12,
  protection: "guarded",
  protection_label: "Guarded",
  guards: ["requireLogin (router)"],
  ownership: "checked",
  ownership_label: "Compared with the caller",
  changes_state: false,
  attention: false,
};
const open: AccessMap["routes"][number] = {
  ...guarded,
  method: "DELETE",
  handler: "dropCrate",
  line: 30,
  protection: "unguarded",
  protection_label: "No guard found",
  guards: [],
  ownership: "missing",
  ownership_label: "No owner check found",
  changes_state: true,
  attention: true,
};

function reply(routes: AccessMap["routes"], more: Partial<AccessMap> = {}): AccessMap {
  return { analysed: true, note: "What the map covers.", omitted: 0, totals: [{ label: "Guarded", count: 1 }], routes, ...more };
}

async function card(data: AccessMap) {
  await serveApi({ "GET /scans/scn_1/access-map": data });
  return renderPage(<ScanAccessMap scanId="scn_1" />);
}

const rows = () => within(screen.getByRole("table")).getAllByRole("row").slice(1);

describe("the access-control map of a scan", () => {
  it("starts with the routes that need attention and shows the others on request", async () => {
    await card(reply([open, guarded]));
    const only = await screen.findByLabelText<HTMLInputElement>("Only what needs attention (1)");
    expect(only.checked).toBe(true);
    expect(rows()).toHaveLength(1);
    expect(rows()[0]!.textContent).toContain("DELETE /crates/:id");
    expect(rows()[0]!.textContent).toContain("No guard found");
    expect(rows()[0]!.textContent).toContain("src/crates.js:30");
    fireEvent.click(only);
    expect(rows()).toHaveLength(2);
    expect(rows()[1]!.textContent).toContain("requireLogin (router)");
  });

  it("shows every route when nothing needs attention", async () => {
    await card(reply([guarded]));
    expect(await screen.findByText("Guarded: 1")).toBeTruthy();
    expect(rows()).toHaveLength(1);
  });

  it("shows a long map in two steps and says when routes were left out", async () => {
    await card(reply(Array.from({ length: 60 }, (_, i) => ({ ...open, line: i + 1 })), { omitted: 3 }));
    await screen.findByText("3 more routes were found than the analysis keeps.");
    expect(rows()).toHaveLength(50);
    fireEvent.click(screen.getByRole("button", { name: "Show all 60 routes" }));
    expect(rows()).toHaveLength(60);
  });

  it("says what it covers when no route was found, and is absent when the analysis was off", async () => {
    const shown = await card(reply([]));
    expect(await screen.findByText("No web route was found")).toBeTruthy();
    expect(screen.getByText("What the map covers.")).toBeTruthy();
    shown.unmount();
    const { container } = await card(reply([], { analysed: false }));
    await waitFor(() => expect(container.querySelector("#scan-access-map")).toBeNull());
  });
});
