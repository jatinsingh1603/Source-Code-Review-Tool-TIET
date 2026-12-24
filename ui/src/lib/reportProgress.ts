import type { ReportProgress } from "@/api/endpoints";

const FORMAT_NAME: Record<string, string> = {
  pdf: "PDF",
  docx: "DOCX",
  html: "HTML",
  sarif: "SARIF",
  json: "JSON",
  csv: "CSV",
  xlsx: "XLSX",
  md: "Markdown",
  compliance: "Compliance annex",
  manifest: "Integrity manifest",
};

export const formatName = (fmt: string) => FORMAT_NAME[fmt] ?? fmt.toUpperCase();

/** What the server is doing for a report that is not ready yet, and since when. */
export function progressText(p: ReportProgress): string {
  const since = p.elapsed_seconds >= 1 ? ` (${Math.round(p.elapsed_seconds)} s)` : "";
  if (p.state === "queued") return `${formatName(p.format)} waits for another report to be rendered${since}.`;
  if (p.format !== "manifest") return `Rendering ${formatName(p.format)}${since}.`;
  if (!p.rendering || p.rendering === "manifest") return `Hashing the reports into the integrity manifest${since}.`;
  return `Rendering ${formatName(p.rendering)} for the integrity manifest, ${p.rendered + 1} of ${p.total - 1} formats${since}.`;
}
