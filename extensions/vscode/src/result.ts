/** What the extension shows of a result of `codekavach findings --json`. */

interface Stored {
  findings: { status: string; severity: string }[];
  summary: { findings_total: number; by_severity: Record<string, number> };
  failed_stages?: string[];
}

// The statuses that count for `--fail-on`; the others were settled by a person or a rule.
const OPEN = new Set(["open", "confirmed"]);

/** `data` with the findings nobody has settled yet, and the counts of those. */
export function openOnly<T extends Stored>(data: T): T {
  const findings = data.findings.filter((f) => OPEN.has(f.status));
  const by_severity: Record<string, number> = {};
  for (const f of findings) by_severity[f.severity] = (by_severity[f.severity] ?? 0) + 1;
  return { ...data, findings, summary: { findings_total: findings.length, by_severity } };
}

/** The message for a scan that did not look for everything, or undefined for a complete one. */
export function incompleteMessage(data: Stored): string | undefined {
  const failed = data.failed_stages ?? [];
  if (failed.length === 0) return undefined;
  return `CodeKavach: the scan is incomplete, so findings may be missing. Failed: ${failed.join(", ")}.`;
}
