import * as path from "path";
import type { Finding, ScanData, Severity } from "./findings.ts";

/** One entry of the Problems panel; lines and columns count from 0, as in the editor. */
export interface Problem {
  file: string;
  start: [line: number, column: number];
  end: [line: number, column: number];
  message: string;
  level: "error" | "warning" | "information";
  code: string;
}

export function levelOf(severity: Severity): Problem["level"] {
  if (severity === "critical" || severity === "high") return "error";
  return severity === "medium" ? "warning" : "information";
}

/** The problem for `finding` of a scan of `folder`, or undefined when it has no place in a file. */
export function problemOf(folder: string, finding: Finding): Problem | undefined {
  const at = finding.locations[0];
  if (!at) return undefined;
  const line = Math.max(0, at.start_line - 1);
  return {
    file: path.join(folder, at.path),
    start: [line, Math.max(0, (at.start_col ?? 1) - 1)],
    // Without a column the whole last line is marked; an editor cuts the range at its end.
    end: [Math.max(line, at.end_line - 1), at.end_col ? at.end_col - 1 : Number.MAX_SAFE_INTEGER],
    message: `${finding.title} [${finding.severity}]`,
    level: levelOf(finding.severity),
    code: finding.cwe.length ? `CWE-${finding.cwe[0]}` : (finding.provenance?.engines?.[0]?.rule_id ?? finding.id),
  };
}

/**
 * The problems of every scanned folder, by file.
 *
 * A folder of the workspace may lie inside another one, and both scans then have the same finding.
 */
export function problemsByFile(scans: ReadonlyMap<string, ScanData>): Map<string, Problem[]> {
  const byFile = new Map<string, Problem[]>();
  const seen = new Set<string>();
  for (const [folder, data] of scans) {
    for (const finding of data.findings) {
      const problem = problemOf(folder, finding);
      if (!problem) continue;
      const key = JSON.stringify([problem.file, problem.start, problem.end, problem.message, problem.code]);
      if (seen.has(key)) continue;
      seen.add(key);
      byFile.set(problem.file, [...(byFile.get(problem.file) ?? []), problem]);
    }
  }
  return byFile;
}

/** The counts of the status bar over every folder. */
export function totals(scans: ReadonlyMap<string, ScanData>): { all: number; critical: number; high: number } {
  const sum = { all: 0, critical: 0, high: 0 };
  for (const { summary } of scans.values()) {
    sum.all += summary.findings_total;
    sum.critical += summary.by_severity.critical ?? 0;
    sum.high += summary.by_severity.high ?? 0;
  }
  return sum;
}
