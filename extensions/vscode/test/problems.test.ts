import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as path from "node:path";
import type { Finding, ScanData } from "../src/findings.ts";
import { levelOf, problemOf, problemsByFile, totals } from "../src/problems.ts";

const finding = (extra: Partial<Finding> = {}): Finding => ({
  id: "find_1",
  title: "SQL injection",
  severity: "high",
  status: "open",
  cwe: [89],
  fingerprint: "ckfp1:1",
  locations: [{ path: "api/db.py", start_line: 10, end_line: 12, start_col: 5, end_col: 20 }],
  ...extra,
});
const data = (...findings: Finding[]): ScanData => ({
  scan_id: "scan_1",
  findings,
  summary: { findings_total: findings.length, by_severity: { high: findings.length } },
});

test("lines and columns are moved from one-based to zero-based", () => {
  assert.deepEqual(problemOf("/work/app", finding()), {
    file: path.join("/work/app", "api/db.py"),
    start: [9, 4],
    end: [11, 19],
    message: "SQL injection [high]",
    level: "error",
    code: "CWE-89",
  });
});

test("a finding without columns marks its lines whole, and one without a place is left out", () => {
  const whole = problemOf("/w", finding({ locations: [{ path: "a.py", start_line: 3, end_line: 3 }] }));
  assert.deepEqual([whole?.start, whole?.end], [[2, 0], [2, Number.MAX_SAFE_INTEGER]]);
  assert.equal(problemOf("/w", finding({ locations: [] })), undefined);
});

test("the code is the weakness, else the rule, else the id", () => {
  const ruled = finding({ cwe: [], provenance: { engines: [{ rule_id: "py.sql" }] } });
  assert.equal(problemOf("/w", ruled)?.code, "py.sql");
  assert.equal(problemOf("/w", finding({ cwe: [] }))?.code, "find_1");
});

test("severities map to the three levels of the panel", () => {
  const levels = (["critical", "high", "medium", "low", "info"] as const).map(levelOf);
  assert.deepEqual(levels, ["error", "error", "warning", "information", "information"]);
});

test("each folder resolves its own paths, and nested folders do not repeat a finding", () => {
  const inner = finding({ locations: [{ path: "db.py", start_line: 10, end_line: 12, start_col: 5, end_col: 20 }] });
  const scans = new Map([
    ["/work/app", data(finding(), finding({ locations: [{ path: "x.py", start_line: 1, end_line: 1 }] }))],
    ["/work/app/api", data(inner)],
    ["/work/other", data(finding())],
  ]);
  const byFile = problemsByFile(scans);
  assert.deepEqual([...byFile.keys()].sort(), ["/work/app/api/db.py", "/work/app/x.py", "/work/other/api/db.py"].map((p) => path.normalize(p)));
  assert.deepEqual([...byFile.values()].map((list) => list.length), [1, 1, 1]);
  assert.deepEqual(totals(scans), { all: 4, critical: 0, high: 4 });
});
