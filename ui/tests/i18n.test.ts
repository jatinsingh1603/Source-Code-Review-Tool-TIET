import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { catalogueKeys, formatDate, plural, t } from "@/i18n";

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return sources(path);
    return /\.(ts|tsx)$/.test(name) ? [path] : [];
  });
}

/** Keys passed as a literal to t() or plural() anywhere under src/. */
function usedKeys(): Set<string> {
  const keys = new Set<string>();
  for (const path of sources(join(__dirname, "..", "src"))) {
    const text = readFileSync(path, "utf8");
    for (const m of text.matchAll(/\bt\("([a-zA-Z0-9_.]+)"/g)) keys.add(m[1] ?? "");
    for (const m of text.matchAll(/\bplural\("([a-zA-Z0-9_.]+)"/g)) {
      keys.add(`${m[1]}.one`);
      keys.add(`${m[1]}.other`);
    }
    for (const m of text.matchAll(/\bt\(`severity\.\$\{sev\}`\)/g)) {
      void m;
      for (const sev of ["critical", "high", "medium", "low"]) keys.add(`severity.${sev}`);
    }
  }
  return keys;
}

describe("the en-GB catalogue", () => {
  it("has every key the code uses, and no key the code does not use", () => {
    const used = usedKeys();
    const known = new Set(catalogueKeys());
    expect([...used].filter((k) => !known.has(k))).toEqual([]);
    expect([...known].filter((k) => !used.has(k))).toEqual([]);
  });

  it("fills placeholders, picks plural forms and formats dates the British way", () => {
    expect(t("trends.chart.label", { count: 3, first: 70, last: 80 })).toBe("Posture score over 3 scans, from 70 to 80");
    expect(plural("trends.kpi.fixedCount", 1)).toBe("1 fixed finding");
    expect(plural("trends.kpi.fixedCount", 1200)).toBe("1,200 fixed findings");
    expect(formatDate("2026-12-08T10:00:00Z")).toBe("8 Dec 2026");
    expect(t("no.such.key")).toBe("no.such.key");
  });
});
