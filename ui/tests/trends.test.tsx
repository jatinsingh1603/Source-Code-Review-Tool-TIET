import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import type { PostureTrendPoint, Trends } from "@/api/types";
import TrendsPage, { PostureChart } from "@/pages/TrendsPage";
import { renderPage, serveApi } from "./support/page";

const point = (id: string, posture: number, finished: string): PostureTrendPoint => ({
  scan_id: id,
  project_id: "p1",
  finished_at: finished,
  open: { critical: 1, high: 2, medium: 0, low: 0, info: 0 },
  open_total: 3,
  new: id === "s1" ? null : 1,
  fixed: id === "s1" ? null : 2,
  posture,
});

const TRENDS: Trends = {
  scans: [point("s1", 70, "2026-12-01T10:00:00Z"), point("s2", 80, "2026-12-08T10:00:00Z")],
  top_cwes: [{ cwe: "CWE-89", open: 4 }],
  posture_scale: "100 minus open findings weighted critical 10, high 5, medium 2, low 1",
  mttr_days: 3.5,
  mttr_delta_days: null,
  mttr_samples: 2,
};

describe("Trends", () => {
  it("draws the posture line with a text alternative", () => {
    render(<PostureChart points={TRENDS.scans} />);
    expect(screen.getByRole("img", { name: /from 70 to 80/ })).toBeTruthy();
  });

  it("needs two scans for a line", () => {
    render(<PostureChart points={TRENDS.scans.slice(0, 1)} />);
    expect(screen.getByText(/Two completed scans/)).toBeTruthy();
  });

  it("shows the latest posture, the table and the top CWEs", async () => {
    await serveApi({ "GET /trends": TRENDS });
    renderPage(<TrendsPage />);
    expect(await screen.findByText("CWE-89 · 4 open")).toBeTruthy();
    expect(screen.getByText("Posture score")).toBeTruthy();
    expect(screen.getByText("3.5")).toBeTruthy();
    expect(screen.getByRole("table")).toBeTruthy();
  });

  it("says so when no scan has finished", async () => {
    await serveApi({ "GET /trends": { ...TRENDS, scans: [], top_cwes: [] } });
    renderPage(<TrendsPage />);
    expect(await screen.findByText("No completed scans yet")).toBeTruthy();
  });
});
