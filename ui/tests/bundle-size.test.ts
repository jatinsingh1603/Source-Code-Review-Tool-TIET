import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { BUDGETS, measure, overBudget } from "../scripts/check-bundle-size.mjs";

describe("bundle size budget", () => {
  it("measures gzip sizes and names what is over budget", () => {
    const dir = mkdtempSync(join(tmpdir(), "bundle-"));
    writeFileSync(join(dir, "a.js"), "x".repeat(10_000));
    writeFileSync(join(dir, "b.css"), "y".repeat(1_000));
    const sizes = measure(dir);
    expect(sizes.largestScript.endsWith("a.js")).toBe(true);
    expect(sizes.totalScriptKb).toBeGreaterThan(0);
    expect(overBudget(sizes)).toEqual([]);
    expect(overBudget(sizes, { ...BUDGETS, totalScriptKb: 0 })).toEqual(["totalScriptKb"]);
  });
});
