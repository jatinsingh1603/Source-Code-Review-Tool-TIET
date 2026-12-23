import { readFileSync } from "node:fs";
import { join } from "node:path";
import { createElement } from "react";
import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { Frontier } from "@/components/Frontier";
import { levelViews, sampleEvaluation, type LevelLeak } from "@/lib/sampleEval";
import { GateTable } from "@/pages/EvaluationPage";

const ROOT = join(__dirname, "..", "..");
const PAIRS: [string, string][] = [
  ["ui/src/data/sample-eval/kavachbank-mock-detection.json", "docs/research/results/kavachbank-mock/results.json"],
  ["ui/src/data/sample-eval/kavachbank-mock-leakage.json", "docs/research/results/kavachbank-mock/leakage/results.json"],
];

describe("sample evaluation results", () => {
  it.each(PAIRS)("%s is an exact copy of %s", (copy, source) => {
    expect(readFileSync(join(ROOT, copy), "utf8")).toBe(readFileSync(join(ROOT, source), "utf8"));
  });

  it("reads every number from the committed results", () => {
    const e = sampleEvaluation();
    expect(e.sample).toBe(true);
    expect(e.benchmarks?.some((b) => b.arm === "SAST only")).toBe(true);
    expect(e.frontier?.map((p) => p.arm)).toEqual(["SAST only", "L1", "L2", "L3", "L4"]);
    for (const b of e.benchmarks ?? []) {
      expect(b.f1).toBeGreaterThan(0);
      expect(b.f1).toBeLessThanOrEqual(1);
    }
  });
});

describe("leakage results with rates that were not measured", () => {
  const levels: Record<string, LevelLeak> = {
    L3: {
      detection_f1: 0.8,
      identifier: { subword_rate: 0.17 },
      canary: { passed: true, seq: [], by_category: { secret: { checked: 3, occurrences: 0 }, term: { checked: 9, occurrences: 0 } } },
    },
    L4: {
      detection_f1: 0.8,
      identifier: { subword_rate: null, reason: "the payloads were cut from no line of code" },
      canary: { passed: false, seq: [4], by_category: { secret: { checked: 3, occurrences: 0 }, term: { checked: 9, occurrences: 1 } } },
    },
  };

  it("keeps an unmeasured rate apart from a rate of zero", () => {
    const v = levelViews(levels);
    expect(v.frontier?.map((p) => p.recovery)).toEqual([0.17, null]);
    expect(v.leakage?.[1]).toEqual({ level: "L4", recovery: null, note: "the payloads were cut from no line of code" });
    expect(v.attacks?.find((a) => a.experiment === "Identifier recovery")?.by_level?.L4).toBeNull();
  });

  it("draws measured points inside the axis and names the unmeasured level", () => {
    render(createElement(Frontier, { points: levelViews(levels).frontier ?? [] }));
    expect(screen.getByRole("img").getAttribute("aria-label")).toBe("L3 F1 0.80 at 17.0% recovery; L4 F1 0.80, recovery not measured");
    expect(screen.getByText("L4: recovery not measured")).toBeTruthy();
    expect(screen.getByText("20%")).toBeTruthy();
    expect(screen.queryByText(/off chart/)).toBeNull();
  });

  it("shows every category of the gate and the ledger entries that failed it", () => {
    render(createElement(GateTable, { gate: levelViews(levels).gate ?? [] }));
    for (const name of ["Secrets", "Personal data", "Business terms", "Original names"]) expect(screen.getByText(name)).toBeTruthy();
    expect(screen.getByText("Failed: ledger entries 4")).toBeTruthy();
    expect(screen.getByRole("status").textContent).toBe("Failed");
    expect(screen.getAllByText("not checked").length).toBe(4); // personal data and names, at both levels
  });
});
