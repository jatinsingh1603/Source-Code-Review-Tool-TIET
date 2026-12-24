import { fireEvent, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { endpoints } from "@/api/endpoints";
import type { SarifImport } from "@/api/types";
import { SarifDialog } from "@/components/SarifDialog";
import FindingsPage from "@/pages/FindingsPage";
import { engineLabel } from "@/lib/display";
import { calls, renderPage, serveApi } from "./support/page";

const log = (tool: string): SarifImport => ({ tool, results: 4, bytes: 100, uploaded_at: "2026-12-24T00:00:00Z", uploaded_by: "admin" });

describe("SARIF logs of the client's own scanners", () => {
  it("are uploaded for the project's next scans, and removed", async () => {
    await serveApi();
    const project = (await endpoints.projects())[0]!;
    let kept = [log("sonar")];
    const sent: FormData[] = [];
    const path = `/projects/${project.id}/sarif`;
    await serveApi({
      [`GET ${path}`]: () => kept,
      [`POST ${path}`]: (body: FormData) => (sent.push(body), (kept = [...kept, log("semgrep")]), kept[1]),
      [`DELETE ${path}/sonar`]: () => ((kept = kept.slice(1)), { ok: true }),
    });
    renderPage(<SarifDialog project={project} onClose={() => {}} />, "/findings");
    await screen.findByText("sonar");
    const upload = screen.getByRole<HTMLButtonElement>("button", { name: "Upload" });
    expect(upload.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("SARIF file"), { target: { files: [new File(["{}"], "semgrep.sarif")] } });
    fireEvent.change(screen.getByLabelText("Tool"), { target: { value: " semgrep " } });
    fireEvent.click(upload);
    await screen.findByText("semgrep");
    expect([sent[0]!.get("tool"), (sent[0]!.get("file") as File).name]).toEqual(["semgrep", "semgrep.sarif"]);
    // Nothing changes on the page behind it, so the dialog says when it will.
    expect((await screen.findByRole("link", { name: "Start a scan" })).getAttribute("href")).toBe(`/projects/${project.id}/scan`);

    fireEvent.click(screen.getByRole("button", { name: "Remove the log of sonar" }));
    await waitFor(() => expect(screen.queryByText("sonar")).toBeNull());
    expect(calls.some((c) => c.startsWith(`DELETE ${path}/sonar`))).toBe(true);
  });

  it("are offered to those who may change the project, on a button that works", async () => {
    await serveApi();
    renderPage(<FindingsPage />, "/findings");
    fireEvent.click(await screen.findByRole("button", { name: "Upload SARIF" }));
    expect(await screen.findByRole("dialog", { name: /^SARIF logs of / })).toBeTruthy();
  });

  it("name their tool, not the engine of the same name that CodeKavach runs", () => {
    expect(engineLabel("external-sarif.semgrep")).toBe("semgrep (SARIF)");
    expect(engineLabel("opengrep")).toBe("Opengrep");
  });
});
