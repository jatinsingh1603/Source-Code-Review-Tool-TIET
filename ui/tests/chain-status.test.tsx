import { fireEvent, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { api } from "@/api/client";
import type { PrivacySummary, Scan } from "@/api/types";
import { chainStatus } from "@/lib/chain";
import LedgerPage from "@/pages/LedgerPage";
import PrivacyPage from "@/pages/PrivacyPage";
import { renderPage, serveApi } from "./support/page";

/** The newest completed scan and its privacy summary, as the server would answer them. */
async function completedScan(): Promise<{ id: string; privacy: PrivacySummary }> {
  await serveApi();
  const scans = await api.get<Scan[]>("/scans");
  const scan = scans.find((s) => s.status === "completed" && s.privacy_level !== "L0")!;
  return { id: scan.id, privacy: await api.get<PrivacySummary>(`/scans/${scan.id}/privacy`) };
}

const EMPTY = { chain_ok: null, chain_status: "not_checked", chain_entries: 0, privacy_score: null } as const;

describe("ledger chain status", () => {
  it("reads three states, also from a server that only sends chain_ok", () => {
    expect(chainStatus({ chain_ok: true })).toBe("verified");
    expect(chainStatus({ chain_ok: false })).toBe("broken");
    expect(chainStatus({ chain_ok: null })).toBe("not_checked");
    expect(chainStatus({ chain_ok: true, chain_status: "not_checked" })).toBe("not_checked");
  });

  it("never calls an empty ledger verified in the Privacy Centre, and shows no score", async () => {
    const { id, privacy } = await completedScan();
    await serveApi({ [`GET /scans/${id}/privacy`]: { ...privacy, ...EMPTY } });
    renderPage(<PrivacyPage />, `/privacy?scan=${id}`);
    expect(await screen.findByText(/Ledger chain not checked \(no ledger entries\)/)).toBeTruthy();
    expect(screen.getByText("not scored: no ledger entries to verify")).toBeTruthy();
    expect(screen.queryByText(/Ledger chain verified/)).toBeNull();
  });

  it("says why a chain is broken", async () => {
    const { id, privacy } = await completedScan();
    const why = "the scan's own record counts more requests than the ledger holds";
    await serveApi({
      [`GET /scans/${id}/privacy`]: { ...privacy, chain_ok: false, chain_status: "broken", chain_reason: why },
    });
    renderPage(<LedgerPage />, `/privacy/ledger?scan=${id}`);
    expect(await screen.findByText(`Chain broken: ${why}`)).toBeTruthy();
  });

  it("does not report success when Verify again finds an empty ledger", async () => {
    const { id, privacy } = await completedScan();
    await serveApi({
      [`GET /scans/${id}/privacy`]: { ...privacy, ...EMPTY },
      [`POST /scans/${id}/ledger/verify`]: { ok: null, chain_ok: null, chain_status: "not_checked", entries: 0 },
    });
    renderPage(<LedgerPage />, `/privacy/ledger?scan=${id}`);
    expect(await screen.findByText("Chain not checked: the ledger holds no entry")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Verify again" }));
    expect(await screen.findByText("Nothing to verify")).toBeTruthy();
    expect(screen.queryByText("Ledger chain verified")).toBeNull();
  });
});
