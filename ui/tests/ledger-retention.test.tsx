import { screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { api } from "@/api/client";
import type { Scan } from "@/api/types";
import LedgerPage from "@/pages/LedgerPage";
import { renderPage, serveApi } from "./support/page";

describe("retention basis of a ledger entry", () => {
  it("is shown when the entry records one, and left out for an older entry", async () => {
    await serveApi();
    const scan = (await api.get<Scan[]>("/scans")).find((s) => s.status === "completed" && s.privacy_level !== "L0")!;
    const path = `/scans/${scan.id}/ledger/1`;
    const detail = await api.get<{ entry: object }>(path);
    await serveApi({ [`GET ${path}`]: { ...detail, entry: { ...detail.entry, retention_basis: "unverified" } } });
    const page = renderPage(<LedgerPage />, `/privacy/ledger?scan=${scan.id}&seq=1`);
    expect(await screen.findByText("Terms not verified")).toBeTruthy();
    page.unmount();
    await serveApi({ [`GET ${path}`]: { ...detail, entry: { ...detail.entry, retention_basis: null } } });
    renderPage(<LedgerPage />, `/privacy/ledger?scan=${scan.id}&seq=1`);
    expect(await screen.findByText("Leak check")).toBeTruthy();
    expect(screen.queryByText("Retention")).toBeNull();
  });
});
