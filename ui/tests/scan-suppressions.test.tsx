import { describe, expect, it } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import type { Finding, Scan, Suppressions } from "@/api/types";
import { api } from "@/api/client";
import { ScanSuppressions } from "@/components/ScanSuppressions";
import FindingDetailPage from "@/pages/FindingDetailPage";
import { renderPage, serveApi } from "./support/page";

const nothing: Suppressions = { change: null, note: "What the list means.", summary: [], problems: [], items: [] };
const settled: Suppressions["items"][number] = {
  finding_id: "find_01ARYZ6S41TSV4RRFFQ69G5FAV",
  severity: "high",
  title: "Port open to everyone",
  location: "deploy/k8s.yaml:4",
  label: "Suppressed",
  in_effect: true,
  source: "suppressions file",
  rule: "iac.*",
  why: "Only the <b>backup host</b> may call it",
  who: "Platform security",
  until: "2999-01-31",
  place: ".codekavach/suppressions.yaml:7",
  reason: null,
};

async function show(data: Suppressions) {
  await serveApi({ "GET /scans/scn_1/suppressions": data });
  return renderPage(<ScanSuppressions scanId="scn_1" />);
}

describe("the suppressed and known findings of a scan", () => {
  it("says who, why and until when, as text", async () => {
    await show({ ...nothing, items: [settled] });
    const row = within(await screen.findByRole("table")).getAllByRole("row")[1]!;
    for (const words of [settled.why, settled.who, settled.until, settled.place, settled.location]) expect(row.textContent).toContain(words);
  });

  it("says why an entry of the change has no effect, and which entries are not valid", async () => {
    const proposed = { ...settled, label: "No effect: added by this change", in_effect: false, reason: "added by the change under review" };
    await show({
      ...nothing,
      change: { base: "main", summary: "Compared with main, this change introduced one finding." },
      summary: ["This change tries to suppress one finding."],
      problems: ["Line 9 names no rule."],
      items: [proposed],
    });
    expect(await screen.findByText("This change tries to suppress one finding.")).toBeTruthy();
    expect(screen.getByText(/Compared with main/)).toBeTruthy();
    expect(screen.getByText("Line 9 names no rule.")).toBeTruthy();
    expect(screen.getByRole("table").textContent).toContain("Without effect because: added by the change under review");
  });

  it("is absent when there is nothing to say", async () => {
    const { container } = await show(nothing);
    await waitFor(() => expect(container.querySelector(".card")).toBeNull());
    expect(screen.queryByText("Suppressed and known findings")).toBeNull();
  });

  it("is told on the finding too, whose status only the entry can have set", async () => {
    await serveApi();
    const scan = (await api.get<Scan[]>("/scans")).find((s) => s.status === "completed")!;
    const [one] = await api.get<Finding[]>(`/scans/${scan.id}/findings`);
    const finding = await api.get<Finding>(`/findings/${one!.id}`);
    await serveApi({
      [`GET /findings/${one!.id}`]: {
        ...finding,
        status: "suppressed",
        change: "existing",
        change_label: "Existed before this change",
        decision: "suppressed",
        suppression: { ...settled, source_label: settled.source },
      },
    });
    renderPage(<FindingDetailPage />, `/findings/${one!.id}`, "/findings/:id");
    const status = await screen.findByRole<HTMLSelectElement>("combobox", { name: "Status" });
    expect(status.value).toBe("suppressed");
    expect(screen.getByRole<HTMLOptionElement>("option", { name: "Suppressed" }).disabled).toBe(true);
    expect(screen.getByText(settled.why)).toBeTruthy();
    expect(screen.getByText("Existed before this change")).toBeTruthy();
  });
});
