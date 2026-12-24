import { afterEach, describe, expect, it, vi } from "vitest";
import { act, renderHook, screen, waitFor } from "@testing-library/react";
import { endpoints } from "@/api/endpoints";
import { setMockStream } from "@/api/events";
import type { Scan } from "@/api/types";
import { CATCH_UP_MS, useScanTimeline } from "@/app/useScanTimeline";
import ScanPage from "@/pages/ScanPage";
import { calls, renderPage, serveApi } from "./support/page";

const logRow = (id: number, type: string, data: Record<string, unknown>) => ({ id, type, data: { at: "2026-12-01T10:00:00Z", ...data } });

afterEach(() => vi.unstubAllGlobals());

describe("a scan page whose event stream is lost", () => {
  it("says so, follows the scan by polling and still completes", { timeout: 30_000 }, async () => {
    await serveApi();
    const sample = (await endpoints.scans()).find((s) => s.status === "completed")!;
    let scan: Scan = { ...sample, status: "running", finished_at: null, findings_total: 0 };
    let log = [logRow(1, "stage", { name: "ingest", status: "done", count: 7 })];
    await serveApi({ [`GET /scans/${sample.id}`]: () => scan, [`GET /scans/${sample.id}/log`]: () => log });
    // The real stream reader, in front of a server that refuses every stream.
    setMockStream(null);
    vi.stubGlobal("fetch", vi.fn(async () => new Response("no", { status: 503 })));

    renderPage(<ScanPage />, `/scans/${sample.id}`, "/scans/:id");
    expect(await screen.findByText(/Live updates were interrupted/)).toBeTruthy();
    expect(await screen.findByText(/reads its progress every five seconds/, {}, { timeout: 10_000 })).toBeTruthy();
    // The log read instead of the stream reaches the pipeline.
    expect(await screen.findByText("7 files")).toBeTruthy();

    scan = { ...sample, status: "completed" };
    const before = calls.filter((c) => c === `GET /scans/${sample.id}/privacy`).length;
    expect(await screen.findByText("Scan completed", {}, { timeout: 10_000 })).toBeTruthy();
    expect(screen.queryByText(/Live updates/)).toBeNull();
    await waitFor(() => expect(calls.filter((c) => c === `GET /scans/${sample.id}/privacy`).length).toBeGreaterThan(before));
    log = [];
  });

  it("reads the log once when the scan is over and an open stream has delivered nothing", async () => {
    await serveApi({ "GET /scans/s1/log": [logRow(1, "log", { level: "info", message: "a" })] });
    setMockStream(() => () => {});
    vi.useFakeTimers();
    try {
      const { result } = renderHook(() => useScanTimeline("s1", true, true));
      expect(result.current.ready).toBe(false);
      await act(() => vi.advanceTimersByTimeAsync(CATCH_UP_MS + 10));
      expect(result.current.ready).toBe(true);
      expect(result.current.events.map((e) => e.type)).toEqual(["log"]);
    } finally {
      vi.useRealTimers();
    }
  });
});
