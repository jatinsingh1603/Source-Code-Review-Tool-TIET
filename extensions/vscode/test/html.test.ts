import { test } from "node:test";
import * as assert from "node:assert/strict";
import { findingHtml } from "../src/html.ts";
import type { Finding } from "../src/findings.ts";

const ATTACK = `"><img src=x onerror=alert(1)><script>alert('&')</script>`;

test("no text of a finding becomes markup", () => {
  // Every one of these comes from the code under review, a rule or a model.
  const finding = {
    id: ATTACK,
    title: ATTACK,
    severity: ATTACK,
    status: ATTACK,
    confidence: ATTACK,
    cwe: [79],
    owasp: [{ id: ATTACK }],
    description: ATTACK,
    remediation: ATTACK,
    fingerprint: ATTACK,
    locations: [{ path: ATTACK, start_line: 1, end_line: 1 }],
    evidence: [{ lines: [{ number: 1, text: ATTACK }] }],
    provenance: { engines: [{ rule_id: ATTACK }] },
  } as unknown as Finding;
  const html = findingHtml(finding);
  assert.doesNotMatch(html, /<img|<script/);
  assert.equal(html.split("&lt;img src=x onerror=alert(1)&gt;").length - 1, 11);
  assert.match(html, /&#39;&amp;&#39;/);
});

test("the page may load and run nothing", () => {
  const html = findingHtml({ id: "a", title: "t", severity: "low", status: "open", cwe: [], fingerprint: "f", locations: [] });
  assert.match(html, /default-src 'none'; style-src 'unsafe-inline'/);
});
