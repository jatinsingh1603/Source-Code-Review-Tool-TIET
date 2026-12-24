import { fireEvent, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { endpoints } from "@/api/endpoints";
import type { ProtectedEntry } from "@/api/types";
import { ProtectedContent } from "@/components/ProtectedContent";
import PolicyPage from "@/pages/PolicyPage";
import { renderPage, serveApi } from "./support/page";

const entry = (id: string, more: Partial<ProtectedEntry> = {}): ProtectedEntry => ({
  id, label: id, kind: "code", action: "block", files: 1, functions: 3, values: 0, created: "2026-12-24", ...more,
});

describe("protected content", () => {
  it("registers code and values, shows the copies and removes an entry", async () => {
    await serveApi();
    const project = (await endpoints.projects())[0]!;
    const path = `/projects/${project.id}/protected`;
    let kept = [entry("pricing")];
    const sent: unknown[] = [];
    const parsed = (body: unknown) => (typeof body === "string" ? JSON.parse(body) : body);
    await serveApi({
      [`GET ${path}`]: () => ({ entries: kept, source_available: true }),
      [`GET ${path}/check`]: () => ({
        registered: 1, values: 0,
        matches: [{ path: "shop/old.py", action: "block", label: "pricing", reason: "copy", function: "f1", line: 7, same_pct: 92 }],
      }),
      [`POST ${path}/code`]: (body: unknown) => (sent.push(parsed(body)), (kept = [...kept, entry("fraud", { action: "l4" })]), kept[1]),
      [`POST ${path}/values`]: (body: unknown) => (sent.push(parsed(body)), (kept = [...kept, entry("numbers", { kind: "values", values: 2 })]), kept[2]),
      [`DELETE ${path}/pricing`]: () => ((kept = kept.slice(1)), { ok: true }),
    });
    renderPage(<ProtectedContent project={project} />, "/policy");
    await screen.findByText("pricing");
    fireEvent.click(screen.getByRole("button", { name: "Find copies" }));
    expect(await screen.findByText(/f1 \(line 7\) is 92% the same as pricing/)).toBeTruthy();

    fireEvent.change(screen.getByLabelText("File or folder"), { target: { value: " src/fraud " } });
    fireEvent.change(screen.getByLabelText("Treat as"), { target: { value: "l4" } });
    fireEvent.click(screen.getByRole("button", { name: "Protect code" }));
    await screen.findByText(/abstract facts only \(L4\), since/);
    const values = screen.getByLabelText<HTMLTextAreaElement>("Values");
    fireEvent.change(values, { target: { value: "ACME-0012\nACME-0013" } });
    fireEvent.click(screen.getByRole("button", { name: "Protect values" }));
    await screen.findByText("numbers");
    expect(values.value).toBe("");
    expect(sent).toEqual([{ path: "src/fraud", action: "l4" }, { values: "ACME-0012\nACME-0013" }]);

    fireEvent.click(screen.getByRole("button", { name: "Remove pricing" }));
    await waitFor(() => expect(screen.queryByText("pricing")).toBeNull());
  });

  it("is on the policy page, and says when a scan is needed first", async () => {
    await serveApi();
    const project = (await endpoints.projects())[0]!;
    await serveApi({ [`GET /projects/${project.id}/protected`]: () => ({ entries: [], source_available: false }) });
    renderPage(<PolicyPage />, "/policy");
    expect(await screen.findByText(/Scan the project once/)).toBeTruthy();
    expect(screen.queryByLabelText("File or folder")).toBeNull();
  });
});
