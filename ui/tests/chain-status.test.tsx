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

  it("states what a verified chain was checked against, and warns of payloads without an entry", async () => {
    const { id, privacy } = await completedScan();
    const weak = "no keyed check: this ledger is not encrypted";
    await serveApi({
      [`GET /scans/${id}/privacy`]: { ...privacy, chain_guarantee: weak },
      [`POST /scans/${id}/ledger/verify`]: {
        ok: true, chain_ok: true, chain_status: "verified", entries: 2, chain_guarantee: weak, payloads_orphaned: 2,
      },
    });
    renderPage(<LedgerPage />, `/privacy/ledger?scan=${id}`);
    expect(await screen.findByText(`What the check rests on: ${weak}.`)).toBeTruthy();
    expect(screen.queryByText(/named by no ledger entry/)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Verify again" }));
    expect(await screen.findByText(/^2 stored payloads are named by no ledger entry/)).toBeTruthy();
  });

  const verifyAnswers = async (answer: Record<string, unknown>) => {
    const { id } = await completedScan();
    const body = { chain_ok: true, chain_status: "verified", entries: 2, ...answer };
    await serveApi({ [`POST /scans/${id}/ledger/verify`]: body });
    renderPage(<LedgerPage />, `/privacy/ledger?scan=${id}`);
    fireEvent.click(await screen.findByRole("button", { name: "Verify again" }));
  };

  it("names a changed payload as the reason", async () => {
    await verifyAnswers({ ok: false, hashes_ok: 1, hashes_mismatched: 1 });
    expect(await screen.findByText("Chain broken: 1 stored payload was changed after it was recorded")).toBeTruthy();
  });

  it("claims no check that was not made or that found something", async () => {
    await verifyAnswers({ ok: true, hashes_ok: 0, payloads_unreadable: 2, terms_checked: 3, terms_found: 1 });
    expect(await screen.findByText(/payload hash checks passed, 1 listed term found/)).toBeTruthy();
    expect(screen.getByText(/^2 stored payloads were not checked/)).toBeTruthy();
    expect(screen.queryByText(/every hash matches/)).toBeNull();
  });

  it("sends an entry hash the reader kept, and refuses text that is not one", async () => {
    const { id } = await completedScan();
    const asked: unknown[] = [];
    const head = "ab".repeat(32);
    await serveApi({
      [`POST /scans/${id}/ledger/verify`]: (_body: unknown, query: Record<string, unknown>) => {
        asked.push(query.expect_head);
        return {
          ok: false, chain_ok: false, chain_status: "broken", entries: 2, expected_head: head,
          chain_reason: "no entry has the expected hash",
        };
      },
    });
    renderPage(<LedgerPage />, `/privacy/ledger?scan=${id}`);
    const field = await screen.findByLabelText("Entry hash you kept elsewhere");
    const button = screen.getByRole("button", { name: "Verify again" }) as HTMLButtonElement;
    fireEvent.change(field, { target: { value: "not a hash" } });
    expect(button.disabled).toBe(true);
    fireEvent.change(field, { target: { value: ` ${head.toUpperCase()} ` } });
    fireEvent.click(button);
    expect(await screen.findByText("Chain broken: no entry has the expected hash")).toBeTruthy();
    expect(asked).toEqual([head]);
  });
});
