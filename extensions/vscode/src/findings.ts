import { execFile } from "child_process";
import { resolveExecutable } from "./executable.ts";
import { openOnly } from "./result.ts";

export type Severity = "info" | "low" | "medium" | "high" | "critical";

export interface Finding {
  id: string;
  title: string;
  severity: Severity;
  status: string;
  confidence?: string;
  cwe: number[];
  owasp?: { id: string; title?: string }[];
  description?: string;
  remediation?: string;
  fingerprint: string;
  locations: { path: string; start_line: number; end_line: number; start_col?: number; end_col?: number }[];
  evidence?: { lines: { number: number; text: string }[] }[];
  provenance?: { engines?: { rule_id: string }[] };
}

export interface ScanData {
  scan_id: string;
  summary: { findings_total: number; by_severity: Record<string, number> };
  findings: Finding[];
  failed_stages?: string[];
  /** What the scan said it did not do; absent for a stored scan. */
  warnings?: string[];
}

export interface Settings {
  executable: string;
  privacyLevel: string;
  provider: string;
}

/** Where one call of the command runs. */
export interface Where {
  /** The folder to scan. */
  folder: string;
  /** Every folder of the workspace: the command may lie in none of them. */
  workspace: readonly string[];
  /** Stops the command when it is aborted. */
  signal?: AbortSignal;
}

/** The user stopped the command; nothing went wrong. */
export class Cancelled extends Error {
  constructor() {
    super("The scan was cancelled.");
  }
}

interface Notice {
  code: string;
  message: string;
  hint?: string | null;
}

interface Envelope<T> {
  ok: boolean;
  data?: T;
  errors?: Notice[];
  warnings?: Notice[];
}

const TIMEOUT = 60 * 60 * 1000;
/** What a scan gets to end by itself, so that it can stop its engines and close its records. */
const GRACE = 10 * 1000;

function run(configured: string, args: string[], where: Where): Promise<string> {
  const { folder: cwd, workspace, signal } = where;
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new Cancelled());
      return;
    }
    let executable: string;
    try {
      executable = resolveExecutable(configured, [cwd, ...workspace]);
    } catch (e) {
      reject(e);
      return;
    }
    let late = false;
    let force: NodeJS.Timeout | undefined;
    const child = execFile(executable, args, { cwd, maxBuffer: 256 * 1024 * 1024 }, (err, stdout) => {
      clearTimeout(limit);
      clearTimeout(force);
      signal?.removeEventListener("abort", stop);
      if (signal?.aborted) {
        reject(new Cancelled());
      } else if (late) {
        reject(new Error("CodeKavach ran for more than an hour and was stopped. Scan a smaller folder."));
      } else if (err && (err as NodeJS.ErrnoException).code === "ENOENT") {
        reject(new Error(`Cannot run '${executable}'. Install CodeKavach or set codekavach.executable.`));
      } else {
        resolve(stdout);
      }
    });
    function stop(): void {
      child.kill("SIGTERM");
      force = setTimeout(() => child.kill("SIGKILL"), GRACE);
    }
    const limit = setTimeout(() => {
      late = true;
      stop();
    }, TIMEOUT);
    signal?.addEventListener("abort", stop, { once: true });
  });
}

async function json<T>(settings: Settings, args: string[], where: Where): Promise<Envelope<T>> {
  const stdout = await run(settings.executable, ["--json", ...args], where);
  try {
    return JSON.parse(stdout) as Envelope<T>;
  } catch {
    throw new Error("CodeKavach returned no JSON. Run 'codekavach doctor' in a terminal.");
  }
}

function text(notice: Notice): string {
  return `${notice.message}${notice.hint ? ` (${notice.hint})` : ""}`;
}

/** Scan the folder, then load the findings of that scan with what the scan warned about. */
export async function scan(settings: Settings, where: Where): Promise<ScanData> {
  // The editor shows every finding, so no severity may turn the result into an error.
  const args = ["scan", where.folder, "--privacy-level", settings.privacyLevel, "--fail-on", "none"];
  args.push(...(settings.provider ? ["--provider", settings.provider] : ["--no-llm"]));
  const result = await json<{ scan_id: string }>(settings, args, where);
  if (!result.ok || !result.data) {
    throw new Error(result.errors?.map(text).join(" ") || "The scan failed. Run 'codekavach scan' in a terminal.");
  }
  const data = await load(settings, where, result.data.scan_id);
  return { ...data, warnings: (result.warnings ?? []).map(text) };
}

/** What a check of the change since the last commit found. */
export interface Check extends ScanData {
  /** The directory the paths of the findings start at; the folder may lie below it. */
  project: string;
}

/**
 * Check what changed in the project of the folder since its last commit.
 *
 * `hook check` asks no model whatever is configured, so neither a provider nor a level is passed.
 * A check that did not finish is an error: it says nothing about the change.
 */
export async function checkChanges(settings: Settings, where: Where): Promise<Check> {
  const result = await json<Check>(settings, ["hook", "check", "--project", where.folder, "--fail-on", "none"], where);
  if (!result.data?.findings) {
    throw new Error(result.errors?.map(text).join(" ") || "The change was not checked.");
  }
  return openOnly(result.data);
}

/** Load the open findings of one stored scan of the folder, by default the latest. */
export async function load(settings: Settings, where: Where, scanId = "latest"): Promise<ScanData> {
  const result = await json<ScanData>(settings, ["findings", where.folder, "--scan", scanId], where);
  if (!result.ok || !result.data) {
    throw new Error(result.errors?.map(text).join(" ") || "No stored scan. Run a scan first.");
  }
  return openOnly(result.data);
}
