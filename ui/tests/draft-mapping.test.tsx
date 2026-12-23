import { screen } from "@testing-library/react";
import { expect, it } from "vitest";
import { api } from "@/api/client";
import type { Finding, Scan } from "@/api/types";
import FindingDetailPage from "@/pages/FindingDetailPage";
import { renderPage, serveApi } from "./support/page";

it("shows a draft compliance mapping by its title, without a clause number", async () => {
  await serveApi();
  const scan = (await api.get<Scan[]>("/scans")).find((s) => s.status === "completed")!;
  const listed = (await api.get<Finding[]>(`/scans/${scan.id}/findings`))[0]!;
  const f = await api.get<Finding>(`/findings/${listed.id}`);
  const compliance = [
    { framework: "pci-dss", clause: "6.2.4", title: "Common attacks are prevented", draft: false },
    { framework: "rbi", clause: null, title: "User Access Control (draft mapping)", draft: true },
  ];
  await serveApi({ [`GET /findings/${f.id}`]: () => ({ ...f, compliance }) });
  renderPage(<FindingDetailPage />, `/findings/${f.id}`, "/findings/:id");
  expect(await screen.findByText("PCI DSS 4.0.1 6.2.4")).toBeTruthy();
  const draft = screen.getByText("RBI Cyber Security Framework User Access Control (draft mapping)");
  expect(draft.getAttribute("title")).toBe("User Access Control (draft mapping)");
});
