import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { api, ApiError } from "@/api/client";
import type { Finding, Scan, TeamDecision } from "@/api/types";
import FindingDetailPage from "@/pages/FindingDetailPage";
import TrendsPage from "@/pages/TrendsPage";
import { calls, renderPage, serveApi } from "./support/page";

function inDays(offset: number): string {
  const d = new Date();
  d.setDate(d.getDate() + offset);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

async function anOpenFinding(): Promise<Finding> {
  await serveApi();
  const scan = (await api.get<Scan[]>("/scans")).find((s) => s.status === "completed")!;
  return (await api.get<Finding[]>(`/scans/${scan.id}/findings`)).find((f) => f.status === "open")!;
}

const decision = (finding: Finding, more: Partial<TeamDecision> = {}): TeamDecision => ({
  id: "dec_1", project_id: "p", finding_id: finding.id, finding_rule: "r", kind: "sanitiser", reason: "framework_protects",
  reason_label: "The framework protects it", note: "It escapes quotes", cwe: 89, scope: "clean of app.py as a sanitiser for CWE-89",
  state: "proposed", author: "developer", created_at: "2026-12-24T10:00:00Z", decided_by: null, decided_at: null, answer: null,
  expires_on: inDays(30), hits: 0, last_hit_at: null, ...more,
});

const open = (f: Finding) => renderPage(<FindingDetailPage />, `/findings/${f.id}`, "/findings/:id");
const card = async () => within(await screen.findByRole("region", { name: "Gate and team decisions" }));

describe("team decisions", () => {
  it("proposes a function as a sanitiser once every part of the scope is given", async () => {
    const f = await anOpenFinding();
    const sent: Record<string, unknown>[] = [];
    await serveApi({
      "GET /decisions": () => (sent.length ? [decision(f)] : []),
      [`POST /findings/${f.id}/decisions`]: (body: Record<string, unknown>) => (sent.push(body), decision(f)),
    });
    open(f);
    const shown = await card();
    expect(await shown.findByText("Nobody has proposed a decision about this finding.")).toBeTruthy();
    fireEvent.click(shown.getByRole("button", { name: "Propose a decision" }));
    const dialog = within(await screen.findByRole("dialog"));
    const send = dialog.getByRole("button", { name: "Propose a decision" }) as HTMLButtonElement;
    fireEvent.change(dialog.getByLabelText("Category"), { target: { value: "accepted_risk" } });
    fireEvent.change(dialog.getByLabelText("Covers"), { target: { value: "sanitiser" } });
    // Accepting a risk does not make a function a protection.
    expect((dialog.getByLabelText("Category") as HTMLSelectElement).value).toBe("");
    fireEvent.change(dialog.getByLabelText("Category"), { target: { value: "framework_protects" } });
    fireEvent.change(dialog.getByLabelText("Function"), { target: { value: " clean " } });
    fireEvent.change(dialog.getByLabelText("Ends on"), { target: { value: inDays(181) } });
    expect(send.disabled).toBe(true);
    fireEvent.change(dialog.getByLabelText("Ends on"), { target: { value: inDays(30) } });
    expect(send.disabled).toBe(false);
    fireEvent.click(send);
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).toMatchObject({ kind: "sanitiser", reason: "framework_protects", function: "clean", expires_on: inDays(30) });
    expect(sent[0]).not.toHaveProperty("path");
    expect(await shown.findByText(/Waiting for approval: clean of app.py/)).toBeTruthy();
  });

  it("lets another person approve, and needs a comment to reject", async () => {
    const f = await anOpenFinding();
    let now = decision(f);
    await serveApi({
      "GET /decisions": () => [now],
      "POST /decisions/dec_1/approve": () => (now = decision(f, { state: "approved", decided_by: "auditor" })),
    }, "auditor");
    open(f);
    const shown = await card();
    expect(((await shown.findByRole("button", { name: "Reject" })) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(shown.getByRole("button", { name: "Approve" }));
    expect(await shown.findByText(/Approved: clean of app.py/)).toBeTruthy();
    expect(shown.queryByRole("button", { name: "Approve" })).toBeNull();
    expect(shown.getByRole("button", { name: "Withdraw" })).toBeTruthy();
  });

  it("offers no approval to the author or to a developer", async () => {
    const f = await anOpenFinding();
    await serveApi({ "GET /decisions": () => [decision(f, { author: "auditor" })] }, "auditor");
    const first = open(f);
    let shown = await card();
    expect(await shown.findByText("Another person has to answer your proposal.")).toBeTruthy();
    expect(shown.queryByRole("button", { name: "Approve" })).toBeNull();
    first.unmount();
    await serveApi({ "GET /decisions": () => [decision(f, { author: "auditor" })] }, "developer");
    open(f);
    shown = await card();
    await shown.findByText(/Waiting for approval/);
    for (const name of ["Approve", "Reject", "Withdraw"]) expect(shown.queryByRole("button", { name })).toBeNull();
  });

  it("opens the proposal when the policy wants a second person for a dismissal", async () => {
    const f = await anOpenFinding();
    await serveApi({
      "GET /decisions": () => [],
      [`PATCH /findings/${f.id}`]: () => {
        throw new ApiError(409, "approval_required", "another person has to approve this");
      },
    });
    open(f);
    fireEvent.change(await screen.findByRole("combobox", { name: "Status" }), { target: { value: "false_positive" } });
    const dialog = within(await screen.findByRole("dialog"));
    fireEvent.change(dialog.getByLabelText("Category"), { target: { value: "wrong_rule" } });
    fireEvent.change(dialog.getByLabelText("Reason"), { target: { value: "Not reachable" } });
    fireEvent.click(dialog.getByRole("button", { name: "Mark false positive" }));
    expect(await screen.findByLabelText("Covers")).toBeTruthy();
  });

  it("shows the counts of each rule for the chosen project", async () => {
    await serveApi();
    const project = (await api.get<{ id: string }[]>("/projects"))[0]!;
    const path = `/projects/${project.id}/rules`;
    await serveApi({
      [`GET ${path}`]: () => ({
        scan_id: "s",
        rules: [{ rule_id: "py.sql", findings: 41, open: 7, confirmed: 3, false_positive: 29, accepted_risk: 2, suppressed: 0, fixed: 0, proposed: 1, active: 5, expired: 6, made_milder: 88 }],
      }),
    });
    renderPage(<TrendsPage />, "/trends");
    const pick = await screen.findByRole("combobox", { name: /project/i });
    await waitFor(() => expect((pick as HTMLSelectElement).options.length).toBeGreaterThan(1));
    expect(calls).not.toContain(`GET ${path}`);
    fireEvent.change(pick, { target: { value: project.id } });
    const row = within((await screen.findByText("py.sql")).closest("tr")!);
    expect(row.getAllByRole("cell").map((c) => c.textContent)).toEqual(["py.sql", "41", "7", "3", "29", "2", "0", "1", "5", "6", "88"]);
  });
});
