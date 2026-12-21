// The dashboard's size budget: fails when the built bundle grows past it.
//
// Budgets are on gzip sizes (what a browser downloads), measured on `npm run build` output:
// the JavaScript loaded for the first page (every .js file that is not a lazily loaded route
// chunk is counted as the entry), all JavaScript together, and all CSS. Raise a budget in this
// file, with the reason in the commit, when a change really needs it.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { gzipSync } from "node:zlib";

export const BUDGETS = {
  largestScriptKb: 80, // the largest single JavaScript file, gzip
  totalScriptKb: 300, // every JavaScript file, gzip
  totalStyleKb: 20, // every CSS file, gzip
};

export function measure(dir) {
  const files = readdirSync(dir).map((name) => join(dir, name)).filter((p) => statSync(p).isFile());
  const gz = (p) => gzipSync(readFileSync(p)).length / 1024;
  const scripts = files.filter((p) => p.endsWith(".js")).map((p) => ({ p, kb: gz(p) }));
  const styles = files.filter((p) => p.endsWith(".css")).map((p) => ({ p, kb: gz(p) }));
  const sum = (xs) => xs.reduce((a, x) => a + x.kb, 0);
  const largest = scripts.reduce((a, x) => (x.kb > a.kb ? x : a), { p: "", kb: 0 });
  return { largestScriptKb: largest.kb, largestScript: largest.p, totalScriptKb: sum(scripts), totalStyleKb: sum(styles) };
}

export function overBudget(sizes, budgets = BUDGETS) {
  return Object.keys(budgets).filter((key) => sizes[key] > budgets[key]);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const dir = process.argv[2] ?? "dist/assets";
  const sizes = measure(dir);
  for (const key of Object.keys(BUDGETS)) {
    console.log(`${key}: ${sizes[key].toFixed(1)} kB of ${BUDGETS[key]} kB`);
  }
  const over = overBudget(sizes);
  if (over.length) {
    console.error(`over budget: ${over.join(", ")} (largest script: ${sizes.largestScript})`);
    process.exit(1);
  }
}
