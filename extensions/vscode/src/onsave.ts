import * as path from "path";
import { Cancelled } from "./findings.ts";
import type { Check, ScanData } from "./findings.ts";

/** How long the editor waits after the last save before it checks. */
export const DELAY = 2000;

/**
 * Runs one job per folder some time after the last request for it.
 *
 * A request while the job of its folder runs stops that job and starts over, so the result that is
 * shown last belongs to the files as they are now.
 */
export class AfterSave {
  private readonly timers = new Map<string, NodeJS.Timeout>();
  private readonly running = new Map<string, AbortController>();

  private readonly job: (folder: string, signal: AbortSignal) => Promise<void>;
  private readonly failed: (folder: string, error: Error) => void;
  private readonly delay: number;

  constructor(
    job: (folder: string, signal: AbortSignal) => Promise<void>,
    failed: (folder: string, error: Error) => void,
    delay = DELAY,
  ) {
    this.job = job;
    this.failed = failed;
    this.delay = delay;
  }

  request(folder: string): void {
    this.cancel(folder);
    this.timers.set(folder, setTimeout(() => void this.start(folder), this.delay));
  }

  cancel(folder: string): void {
    clearTimeout(this.timers.get(folder));
    this.timers.delete(folder);
    this.running.get(folder)?.abort();
    this.running.delete(folder);
  }

  dispose(): void {
    for (const folder of [...this.timers.keys(), ...this.running.keys()]) this.cancel(folder);
  }

  private async start(folder: string): Promise<void> {
    this.timers.delete(folder);
    const controller = new AbortController();
    this.running.set(folder, controller);
    try {
      await this.job(folder, controller.signal);
    } catch (e) {
      if (!(e instanceof Cancelled) && !controller.signal.aborted) this.failed(folder, e as Error);
    } finally {
      if (this.running.get(folder) === controller) this.running.delete(folder);
    }
  }
}

/** The findings of `check` that the last scan of the folder does not show already, by project. */
export function newlyFound(checks: ReadonlyMap<string, Check>, scans: ReadonlyMap<string, ScanData>): Map<string, ScanData> {
  const shown = new Set([...scans.values()].flatMap((data) => data.findings.map((f) => f.fingerprint)));
  const byProject = new Map<string, ScanData>();
  for (const check of checks.values()) {
    byProject.set(check.project, { ...check, findings: check.findings.filter((f) => !shown.has(f.fingerprint)) });
  }
  return byProject;
}

/** The workspace folder a saved file belongs to: the innermost one, and none for CodeKavach's own state. */
export function folderOf(file: string, folders: readonly string[]): string | undefined {
  const inside = folders.filter((folder) => {
    const relative = path.relative(folder, file);
    const first = relative.split(path.sep)[0];
    return relative !== "" && !path.isAbsolute(relative) && first !== ".." && first !== ".codekavach";
  });
  return inside.sort((a, b) => b.length - a.length)[0];
}
