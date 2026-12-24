import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { Cancelled, checkChanges } from "../src/findings.ts";
import type { Check, ScanData, Settings } from "../src/findings.ts";
import { AfterSave, folderOf, newlyFound } from "../src/onsave.ts";

const later = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

function finding(fingerprint: string, status = "open"): Record<string, unknown> {
  return { id: fingerprint, title: "SQL injection", severity: "high", status, cwe: [89], fingerprint, locations: [] };
}

/** A command that logs its arguments and prints `answer`. */
function command(answer: unknown): { settings: Settings; folder: string; calls: () => string[][] } {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ck-save-"));
  const folder = path.join(base, "project");
  fs.mkdirSync(folder);
  const executable = path.join(base, "codekavach");
  const log = path.join(base, "calls");
  const script = `#!${process.execPath}
require("fs").appendFileSync(${JSON.stringify(log)}, JSON.stringify(process.argv.slice(2)) + "\\n");
process.stdout.write(${JSON.stringify(JSON.stringify(answer))});
`;
  fs.writeFileSync(executable, script, { mode: 0o755 });
  const calls = () => fs.readFileSync(log, "utf8").trim().split("\n").map((line) => JSON.parse(line) as string[]);
  return { settings: { executable, privacyLevel: "L1", provider: "agentrouter" }, folder, calls };
}

test("a check after a save passes no provider, whatever is set, and keeps what is open", async () => {
  const data = { project: "/p", findings: [finding("a"), finding("b", "suppressed")], summary: {}, failed_stages: [] };
  const { settings, folder, calls } = command({ ok: true, data });
  const check = await checkChanges(settings, { folder, workspace: [folder] });
  assert.deepEqual(check.findings.map((f) => f.fingerprint), ["a"]);
  assert.deepEqual(calls(), [["--json", "hook", "check", "--project", folder, "--fail-on", "none"]]);
});

test("a check that did not finish is an error and one with a gap keeps its findings", async () => {
  const errors = [{ code: "not_checked", message: "not checked: the time limit was reached" }];
  const late = command({ ok: false, data: null, errors });
  await assert.rejects(checkChanges(late.settings, { folder: late.folder, workspace: [] }), /not checked/);
  const data = { project: "/p", findings: [finding("a")], summary: {}, failed_stages: ["analyse-taint"] };
  const partial = command({ ok: false, data, errors: [{ code: "check_incomplete", message: "x" }] });
  const check = await checkChanges(partial.settings, { folder: partial.folder, workspace: [] });
  assert.equal(check.findings.length, 1);
  assert.deepEqual(check.failed_stages, ["analyse-taint"]);
});

test("many saves give one check, and a save during a check starts it again", async () => {
  const started: AbortSignal[] = [];
  const failures: Error[] = [];
  let finished = 0;
  const saves = new AfterSave(
    async (_folder, signal) => {
      started.push(signal);
      await later(60);
      if (signal.aborted) throw new Cancelled();
      finished += 1;
    },
    (_folder, error) => failures.push(error),
    20,
  );
  for (let i = 0; i < 5; i += 1) saves.request("/p");
  await later(40);
  assert.equal(started.length, 1);
  saves.request("/p");
  assert.equal(started[0].aborted, true);
  await later(150);
  assert.deepEqual([started.length, finished, failures.length], [2, 1, 0]);
  saves.request("/p");
  saves.dispose();
  await later(40);
  assert.equal(started.length, 2);
});

test("a check that fails is reported", async () => {
  const failures: string[] = [];
  const saves = new AfterSave(() => Promise.reject(new Error("not checked")), (folder, e) => failures.push(folder + e.message), 1);
  saves.request("/p ");
  await later(30);
  assert.deepEqual(failures, ["/p not checked"]);
});

test("what the last scan shows is not shown twice", () => {
  const check = { project: "/p", findings: [finding("a"), finding("b")] } as unknown as Check;
  const scan = { findings: [finding("a")] } as unknown as ScanData;
  const found = newlyFound(new Map([["/p/web", check]]), new Map([["/p/web", scan]]));
  assert.deepEqual([...found.keys()], ["/p"]);
  assert.deepEqual(found.get("/p")?.findings.map((f) => f.fingerprint), ["b"]);
});

test("a saved file belongs to the innermost folder, and the state directory to none", () => {
  const folders = [path.join("/w", "a"), path.join("/w", "a", "web")];
  assert.equal(folderOf(path.join("/w", "a", "web", "x.ts"), folders), folders[1]);
  assert.equal(folderOf(path.join("/w", "a", "..x.py"), folders), folders[0]);
  assert.equal(folderOf(path.join("/w", "a", "x.py"), folders), folders[0]);
  assert.equal(folderOf(path.join("/w", "b", "x.py"), folders), undefined);
  assert.equal(folderOf(path.join("/w", "a", ".codekavach", "x.json"), folders), undefined);
});
