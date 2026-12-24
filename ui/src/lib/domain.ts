import type { Finding, FindingStatus, Project, ProviderInfo, Scan, Severity } from "@/api/types";
import { confidenceFraction, SEVERITY_RANK } from "./format";
import { engineLabel, scanLabel } from "./display";
import type { VerdictKind } from "@/components/ui/Badge";

export const CLOSED: FindingStatus[] = ["fixed", "false_positive", "accepted_risk", "suppressed"];
export const isOpen = (f: Pick<Finding, "status">) => !CLOSED.includes(f.status);

export function sevCounts(fs: Pick<Finding, "severity">[]): Record<Severity, number> {
  const c: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of fs) if (f.severity in c) c[f.severity] += 1;
  return c;
}

/** Severity, then CVSS, descending (the Findings table order). */
export function bySeverity(a: Finding, b: Finding): number {
  const s = (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0);
  if (s) return s;
  return (b.cvss4_score ?? 0) - (a.cvss4_score ?? 0);
}

/**
 * LLM verdict for the `.vd` badge (COMPONENTS.md §6): confirmed = vulnerable
 * and confidence >= 0.8; likely = vulnerable below 0.8; needs review =
 * confidence below 0.65; false positive = status false_positive or the model
 * said not vulnerable. A model that could not decide (`is_vulnerable` null) is
 * "needs review" with `undecided` set, never a false positive. `null` when no model
 * reviewed the finding.
 */
export function verdictOf(
  f: Pick<Finding, "llm" | "status" | "llm_reviewed"> & {
    verdict?: string | null;
    confidence?: number | string;
    llm_confidence?: number | string | null;
  },
): { kind: VerdictKind; conf: number | null; undecided?: boolean } | null {
  if (f.status === "false_positive") return { kind: "fp", conf: null };
  const llm =
    f.llm ??
    (f.llm_confidence != null && (f.verdict === "vulnerable" || f.verdict === "not_vulnerable")
      ? { is_vulnerable: f.verdict === "vulnerable", confidence: f.llm_confidence }
      : null);
  if (!llm) {
    // List rows carry the server's verdict word but not the model's confidence.
    if (f.verdict === "not_vulnerable") return { kind: "fp", conf: null };
    if (f.verdict === "uncertain") return { kind: "rev", conf: null, undecided: true };
    if (f.verdict === "vulnerable") return { kind: "like", conf: null };
    return null;
  }
  // Before the negation test: null is no answer, not "not vulnerable".
  if (llm.is_vulnerable === null || llm.is_vulnerable === undefined)
    return { kind: "rev", conf: null, undecided: true };
  const c = confidenceFraction(llm.confidence);
  if (!llm.is_vulnerable) return { kind: "fp", conf: c };
  if (c !== null && c < 0.65) return { kind: "rev", conf: c };
  if (c !== null && c >= 0.8) return { kind: "conf", conf: c };
  return { kind: "like", conf: c };
}

/** The server's names for built-in providers (server/providers.py NAMES), shown while /providers loads. */
const BUILT_IN_NAMES: Record<string, string> = {
  mock: "Mock (offline)",
  replay: "Replay (recorded answers)",
  agentrouter: "AgentRouter (OpenAI Responses)",
  agentrouter_claude: "AgentRouter through Claude Code",
  agentrouter_codex: "AgentRouter through Codex CLI",
  openai: "OpenAI",
  anthropic: "Anthropic",
  gemini: "Google Gemini",
  xai: "xAI",
  openrouter: "OpenRouter",
  groq: "Groq",
  together: "Together AI",
  fireworks: "Fireworks AI",
  deepseek: "DeepSeek",
  model_studio: "Alibaba Cloud Model Studio",
  zai: "Z.ai",
  moonshot: "Moonshot AI",
  sglang: "SGLang",
  llama_cpp: "llama.cpp",
  localai: "LocalAI",
  lmstudio: "LM Studio",
  vllm: "vLLM",
  ollama: "Ollama (local)",
};

export function providerName(id: string | null | undefined, providers?: ProviderInfo[]): string {
  if (!id) return "—";
  if (id === "none") return "None (local only)";
  // Without the fallback the raw id ("mock") showed for a second on every page load.
  return providers?.find((p) => p.id === id)?.name ?? BUILT_IN_NAMES[id] ?? id;
}

/** The provider a scan used: none at L0, whatever provider was recorded (nothing is sent at L0). */
export function scanProviderId(scan: Pick<Scan, "provider" | "privacy_level">): string | null | undefined {
  return scan.privacy_level === "L0" ? "none" : scan.provider;
}

/** "AgentRouter (OpenAI Responses)" → "AgentRouter", for narrow form columns. */
export function shortProviderName(name: string): string {
  return name.replace(/\s*\([^)]*\)\s*$/, "") || name;
}

/** The "Target" text of a scan row: mode and ref when the server reports them, else the project source. */
export function scanTarget(s: Scan, project?: Project | null): string {
  if (s.mode === "diff") return `diff · ${s.ref ? `${s.ref} ` : ""}since ${s.diff?.ref ?? scanLabel(s.diff?.scan_id)}`;
  if (s.ref && s.mode !== "full") return `${s.mode ?? "branch"} · ${s.ref}`;
  const src = project?.source;
  if (!src) return s.project_name ?? "—";
  if (src.ref) return `${src.type === "git" || src.type === "github" ? "branch" : src.type} · ${src.ref}`;
  const up = (src as { upload_name?: string }).upload_name;
  if (up) return `upload · ${up}`;
  if (src.type === "sample") return "sample · built in";
  if (src.path) return `path · ${src.path}`;
  if (src.url) return `git · ${src.url}`;
  return src.type;
}

/** Payload count of a scan, from the embedded privacy summary. */
export function scanPayloads(s: Scan): number | null {
  return s.payloads ?? s.privacy_summary?.payloads ?? null;
}

/**
 * A completed scan of the whole project. A diff scan is about a change that may never be merged, so it is
 * never what the project looks like now, nor what another scan is compared with.
 */
export const isFullScan = (s: Scan): boolean => s.status === "completed" && s.mode !== "diff";

export function sortScans(scans: Scan[]): Scan[] {
  return [...scans].sort((a, b) =>
    (b.created_at ?? b.started_at ?? "").localeCompare(a.created_at ?? a.started_at ?? ""),
  );
}

/** Engine names of a finding (merged engines first-class), as design labels, unique. */
export function enginesOf(f: Finding): string[] {
  const raw: string[] = [];
  if (Array.isArray(f.engines) && f.engines.length) {
    for (const e of f.engines) raw.push(typeof e === "string" ? e : e.engine);
  } else if (f.provenance?.engines?.length) {
    for (const e of f.provenance.engines) raw.push(e.engine);
  } else if (f.engine) raw.push(f.engine);
  return [...new Set(raw.map(engineLabel))];
}

/** The finding's file and line. */
export function locationOf(f: Finding): { path: string; line: number } | null {
  const l = f.locations?.[0];
  if (l) return { path: l.path, line: l.start_line };
  if (f.path) return { path: f.path, line: f.line ?? 0 };
  return null;
}
