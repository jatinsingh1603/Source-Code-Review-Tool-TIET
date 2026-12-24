import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { api } from "@/api/client";
import type { Finding, Scan } from "@/api/types";
import FindingDetailPage from "@/pages/FindingDetailPage";
import FindingsPage from "@/pages/FindingsPage";
import { calls, renderPage, serveApi } from "./support/page";

function inDays(offset: number): string {
  const d = new Date();
  d.setDate(d.getDate() + offset);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

async function openFinding(): Promise<Finding> {
  await serveApi();
  const scans = await api.get<Scan[]>("/scans");
  const scan = scans.find((s) => s.status === "completed")!;
  const findings = await api.get<Finding[]>(`/scans/${scan.id}/findings`);
  return findings.find((f) => f.status === "open")!;
}

describe("Dismissing a finding", () => {
  it("asks for the reason when Status is set to false positive, and sends it", async () => {
    const f = await openFinding();
    const sent: unknown[] = [];
    await serveApi({ [`PATCH /findings/${f.id}`]: (body: unknown) => (sent.push(body), { ...f, status: "false_positive" }) });
    renderPage(<FindingDetailPage />, `/findings/${f.id}`, "/findings/:id");
    const status = (await screen.findByRole("combobox", { name: "Status" })) as HTMLSelectElement;
    fireEvent.change(status, { target: { value: "false_positive" } });
    const dialog = within(await screen.findByRole("dialog"));
    const confirm = dialog.getByRole("button", { name: "Mark false positive" }) as HTMLButtonElement;
    expect(confirm.disabled).toBe(true);
    expect(status.value).toBe("open");
    expect(calls).not.toContain(`PATCH /findings/${f.id}`);
    fireEvent.change(dialog.getByLabelText("Reason"), { target: { value: "Validated upstream" } });
    expect(confirm.disabled).toBe(true);
    fireEvent.change(dialog.getByLabelText("Category"), { target: { value: "trusted_input" } });
    fireEvent.click(confirm);
    await waitFor(() => expect(sent).toEqual([{ status: "false_positive", reason: "trusted_input", comment: "Validated upstream" }]));
  });

  it("asks for the reason and the end date when Status is set to accepted risk", async () => {
    const f = await openFinding();
    const sent: unknown[] = [];
    await serveApi({ [`PATCH /findings/${f.id}`]: (body: unknown) => (sent.push(body), { ...f, status: "accepted_risk" }) });
    renderPage(<FindingDetailPage />, `/findings/${f.id}`, "/findings/:id");
    fireEvent.change(await screen.findByRole("combobox", { name: "Status" }), { target: { value: "accepted_risk" } });
    const dialog = within(await screen.findByRole("dialog"));
    fireEvent.change(dialog.getByLabelText("Reason"), { target: { value: "Vendor patch due" } });
    fireEvent.change(dialog.getByLabelText(/Accept until/), { target: { value: inDays(30) } });
    fireEvent.click(dialog.getByRole("button", { name: "Suppress" }));
    await waitFor(() =>
      expect(sent).toEqual([{ status: "accepted_risk", reason: "accepted_risk", comment: "Vendor patch due", risk_expires_on: inDays(30) }]),
    );
  });

  it("asks once for the reason of a bulk false positive and sends it with every finding", async () => {
    const f = await openFinding();
    const sent: unknown[] = [];
    await serveApi({ "POST /findings/bulk": (body: unknown) => (sent.push(body), { requested: 1, changed: 1, status: "false_positive" }) });
    renderPage(<FindingsPage />, `/findings?scan=${f.scan_id}`);
    const rows = await screen.findAllByRole("checkbox", { name: /^Select (?!all)/ });
    fireEvent.click(rows[0]!);
    fireEvent.click(await screen.findByRole("button", { name: "Mark false positive" }));
    expect(sent).toEqual([]);
    const dialog = within(await screen.findByRole("dialog"));
    fireEvent.change(dialog.getByLabelText("Reason"), { target: { value: "Test fixture" } });
    fireEvent.change(dialog.getByLabelText("Category"), { target: { value: "test_code" } });
    fireEvent.click(dialog.getByRole("button", { name: "Mark false positive" }));
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).toMatchObject({ status: "false_positive", reason: "test_code", comment: "Test fixture" });
  });
});

describe("An unsent comment", () => {
  it("comes back to its author and not to the next person on the tab", async () => {
    const f = await openFinding();
    const draft = async (as: "admin" | "developer") => {
      await serveApi({}, as);
      const page = renderPage(<FindingDetailPage />, `/findings/${f.id}`, "/findings/:id");
      await screen.findByRole("combobox", { name: "Status" });
      // The page shows the box once it knows who is signed in.
      return { box: (await screen.findByLabelText("Add a comment")) as HTMLTextAreaElement, page };
    };
    const first = await draft("admin");
    fireEvent.change(first.box, { target: { value: "Not a finding for the client" } });
    first.page.unmount();
    const other = await draft("developer");
    expect(other.box.value).toBe("");
    other.page.unmount();
    await waitFor(async () => expect((await draft("admin")).box.value).toBe("Not a finding for the client"));
  });
});
