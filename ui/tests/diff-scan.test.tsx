import { fireEvent, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { api } from "@/api/client";
import { endpoints } from "@/api/endpoints";
import type { ChangeState, Finding, Project, Scan } from "@/api/types";
import { pickDefault } from "@/app/useSelectedScan";
import FindingsPage from "@/pages/FindingsPage";
import ScanLaunchPage from "@/pages/ScanLaunchPage";
import { renderPage, serveApi } from "./support/page";

async function base(): Promise<{ project: Project; scan: Scan; providers: unknown[] }> {
  await serveApi();
  const scan = (await api.get<Scan[]>("/scans")).find((s) => s.status === "completed")!;
  const project = (await endpoints.projects()).find((p) => p.id === scan.project_id)!;
  return { project, scan: { ...scan, mode: "full" }, providers: await endpoints.providers() };
}

async function launch(type: string, scans: (scan: Scan) => Scan[], query = "") {
  const { project, scan } = await base();
  const sent: Record<string, unknown>[] = [];
  const shown = { ...project, source: { type, path: "/srv/bank" } };
  await serveApi({
    "GET /projects": [shown],
    [`GET /projects/${project.id}`]: shown,
    "GET /scans": scans(scan),
    [`POST /projects/${project.id}/scans`]: (body: Record<string, unknown>) => (sent.push(body), scan),
  });
  renderPage(<ScanLaunchPage />, `/projects/${project.id}/scan${query}`, "/projects/:id/scan");
  const start = await screen.findByRole<HTMLButtonElement>("button", { name: "Start scan" });
  await waitFor(() => expect(screen.getByLabelText<HTMLSelectElement>("Provider").value).not.toBe(""));
  return { sent, start };
}

describe("a diff scan", () => {
  it("compares with the last full scan", async () => {
    const { sent, start } = await launch("git", (scan) => [scan]);
    fireEvent.click(screen.getByRole("button", { name: "Diff" }));
    expect(await screen.findByRole("option", { name: /^The last full scan \((?!none)/ })).toBeTruthy();
    fireEvent.click(start);
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).toMatchObject({ mode: "diff" });
    expect(sent[0]).not.toHaveProperty("diff_ref");

  });

  it("compares with the branch, tag or commit the user names, and runs again with the same one", async () => {
    const { sent, start } = await launch("git", (scan) => [scan], "?mode=diff&diff_ref=v1");
    expect(screen.getByLabelText<HTMLInputElement>("Branch, tag or commit").value).toBe("v1");
    fireEvent.change(screen.getByLabelText("Branch, tag or commit"), { target: { value: " " } });
    expect(start.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("Branch, tag or commit"), { target: { value: " release/2 " } });
    fireEvent.click(start);
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).toMatchObject({ mode: "diff", diff_ref: "release/2" });
  });

  it("is not started without a base: an upload has no branches, and a diff scan is no base", async () => {
    const { sent, start } = await launch("upload", (scan) => [{ ...scan, mode: "diff", diff: { scan_id: "scn_older01", ref: null } }]);
    fireEvent.click(screen.getByRole("button", { name: "Diff" }));
    expect(await screen.findByText(/no completed full scan to compare with/)).toBeTruthy();
    expect(screen.queryByRole("option", { name: "A branch, tag or commit" })).toBeNull();
    expect(start.disabled).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Full" }));
    await waitFor(() => expect(start.disabled).toBe(false));
    fireEvent.click(start);
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).not.toHaveProperty("mode");
  });

  it("is never the scan the pages open on, and says what it covers when it is chosen", async () => {
    const { scan } = await base();
    const later = "2027-01-01T00:00:00Z";
    const diff: Scan = { ...scan, id: "scn_d1ff00", mode: "diff", diff: { scan_id: null, ref: "main" }, created_at: later, finished_at: later };
    expect(pickDefault([diff, scan])?.id).toBe(scan.id);
    await serveApi({ "GET /scans": [diff, scan], "GET /scans/scn_d1ff00": diff, "GET /scans/scn_d1ff00/findings": [] });
    renderPage(<FindingsPage />, "/findings?scan=scn_d1ff00");
    expect((await screen.findByRole("note")).textContent).toMatch(/the code was compared with main/);
  });

  it("tells what the change did to each finding and lists its own findings under one tab", async () => {
    const { scan } = await base();
    const diff: Scan = { ...scan, id: "scn_d1ff00", mode: "diff", diff: { scan_id: null, ref: "main" } };
    const [one] = await api.get<Finding[]>(`/scans/${scan.id}/findings`);
    const finding = (id: string, title: string, change: ChangeState): Finding => ({
      ...one!,
      id,
      title,
      fingerprint: id,
      status: "open",
      change,
      baseline_state: change === "existing" ? "unchanged" : "new",
    });
    await serveApi({
      "GET /scans": [diff, scan],
      "GET /scans/scn_d1ff00": diff,
      "GET /scans/scn_d1ff00/findings": [finding("find_a1", "Sink left open", "exposed"), finding("find_a2", "Old flaw", "existing")],
    });
    renderPage(<FindingsPage />, "/findings?scan=scn_d1ff00");
    expect((await screen.findByText("Old flaw")).closest("td")!.textContent).toContain("Existed before");
    expect(screen.getByText("Sink left open").closest("td")!.textContent).toContain("Exposed");
    fireEvent.click(screen.getByRole("tab", { name: /Part of this change/ }));
    await waitFor(() => expect(screen.queryByText("Old flaw")).toBeNull());
    expect(screen.getByText("Sink left open")).toBeTruthy();
  });
});
