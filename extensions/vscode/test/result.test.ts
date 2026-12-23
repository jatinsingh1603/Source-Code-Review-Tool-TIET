import { test } from "node:test";
import * as assert from "node:assert/strict";
import { incompleteMessage, openOnly } from "../src/result.ts";

const finding = (status: string, severity: string) => ({ status, severity });

test("a settled finding is neither shown nor counted", () => {
  const data = {
    findings: [
      finding("open", "high"),
      finding("confirmed", "low"),
      finding("suppressed", "critical"),
      finding("false_positive", "high"),
      finding("fixed", "high"),
    ],
    summary: { findings_total: 5, by_severity: { critical: 1, high: 3, low: 1 } },
  };
  const shown = openOnly(data);
  assert.deepEqual(shown.findings.map((f) => f.status), ["open", "confirmed"]);
  assert.deepEqual(shown.summary, { findings_total: 2, by_severity: { high: 1, low: 1 } });
});

test("a scan with a failed stage is announced as incomplete", () => {
  const data = { findings: [], summary: { findings_total: 0, by_severity: {} } };
  assert.equal(incompleteMessage(data), undefined);
  assert.equal(incompleteMessage({ ...data, failed_stages: [] }), undefined);
  assert.match(incompleteMessage({ ...data, failed_stages: ["analyse-taint"] }) ?? "", /incomplete.*analyse-taint/);
});
