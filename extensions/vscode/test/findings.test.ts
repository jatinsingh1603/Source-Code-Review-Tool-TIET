import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { Cancelled, load, scan } from "../src/findings.ts";
import type { Settings, Where } from "../src/findings.ts";

const FINDING = {
  id: "find_1",
  title: "Command injection",
  severity: "high",
  status: "open",
  cwe: [78],
  fingerprint: "ckfp1:1",
  locations: [{ path: "app.py", start_line: 5, end_line: 5 }],
};

/** A command that logs its arguments and answers `scan` and `findings` with the bodies given. */
function command(answers: { scan: string; findings?: string }): { settings: Settings; where: Where; calls: () => string[][] } {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ck-run-"));
  const folder = path.join(base, "project");
  fs.mkdirSync(folder);
  const exe = path.join(base, "codekavach");
  const log = path.join(base, "calls");
  const script = `#!${process.execPath}
const fs = require("fs");
const args = process.argv.slice(2);
fs.appendFileSync(${JSON.stringify(log)}, JSON.stringify(args) + "\\n");
if (args[1] === "scan") { ${answers.scan} } else { ${answers.findings ?? ""} }
`;
  fs.writeFileSync(exe, script, { mode: 0o755 });
  const calls = () => fs.readFileSync(log, "utf8").trim().split("\n").map((line) => JSON.parse(line) as string[]);
  return { settings: { executable: exe, privacyLevel: "L3", provider: "" }, where: { folder, workspace: [folder] }, calls };
}

const print = (value: unknown, code = 0): string =>
  `process.stdout.write(${JSON.stringify(JSON.stringify(value))}); process.exitCode = ${code};`;
const STORED = print({ ok: true, data: { scan_id: "scan_7", findings: [FINDING, { ...FINDING, status: "suppressed" }], summary: {} } });

test("a scan runs without a provider, loads its own findings and keeps its warnings", async () => {
  const warnings = [{ code: "not_analysed", message: "One file was too large.", hint: "raise the limit" }];
  const { settings, where, calls } = command({ scan: print({ ok: true, data: { scan_id: "scan_7" }, warnings }), findings: STORED });
  const data = await scan(settings, where);
  assert.deepEqual(data.findings.map((f) => f.status), ["open"]);
  assert.deepEqual(data.warnings, ["One file was too large. (raise the limit)"]);
  const [first, second] = calls();
  assert.deepEqual(first, ["--json", "scan", where.folder, "--privacy-level", "L3", "--fail-on", "none", "--no-llm"]);
  assert.deepEqual(second, ["--json", "findings", where.folder, "--scan", "scan_7"]);
});

test("a chosen provider is passed on and the review is not switched off", async () => {
  const { settings, where, calls } = command({ scan: print({ ok: true, data: { scan_id: "scan_7" } }), findings: STORED });
  await scan({ ...settings, provider: "ollama" }, where);
  assert.deepEqual(calls()[0].slice(-2), ["--provider", "ollama"]);
  assert.ok(!calls()[0].includes("--no-llm"));
});

test("a refused scan says why and does not show the findings of an older one", async () => {
  const errors = [{ code: "consent_required", message: "No consent is recorded.", hint: "run codekavach consent" }];
  const { settings, where, calls } = command({ scan: print({ ok: false, errors }, 3), findings: STORED });
  await assert.rejects(scan(settings, where), { message: "No consent is recorded. (run codekavach consent)" });
  assert.equal(calls().length, 1);
});

test("output that is no JSON is an error and not an empty result", async () => {
  const { settings, where } = command({ scan: 'process.stdout.write("Traceback"); process.exitCode = 1;', findings: "" });
  await assert.rejects(scan(settings, where), /returned no JSON/);
  await assert.rejects(load(settings, where), /returned no JSON/);
});

test("a command that is not installed is named", async () => {
  const { settings, where } = command({ scan: "" });
  await assert.rejects(scan({ ...settings, executable: "no-such-codekavach" }, where), /Cannot find 'no-such-codekavach'/);
});

test("cancelling stops the running command", { timeout: 20_000 }, async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ck-pid-"));
  const pid = path.join(base, "pid");
  const { settings, where, calls } = command({
    scan: `fs.writeFileSync(${JSON.stringify(pid)}, String(process.pid)); setInterval(() => {}, 1000);`,
    findings: STORED,
  });
  const controller = new AbortController();
  const result = assert.rejects(scan(settings, { ...where, signal: controller.signal }), Cancelled);
  while (!fs.existsSync(pid) || !fs.readFileSync(pid, "utf8")) await new Promise((r) => setTimeout(r, 20));
  controller.abort();
  await result;
  assert.throws(() => process.kill(Number(fs.readFileSync(pid, "utf8")), 0), { code: "ESRCH" });
  assert.equal(calls().length, 1);
  await assert.rejects(scan(settings, { ...where, signal: controller.signal }), Cancelled);
  assert.equal(calls().length, 1, "an aborted run starts nothing");
});
