/**
 * The committed evaluation results (docs/research/results, copied to
 * src/data/sample-eval so the Docker build, which sees only ui/, can bundle
 * them; tests/sample-eval.test.ts keeps the copies identical), bundled so the
 * Evaluation and Privacy Centre screens can show measured numbers when the
 * server has no `GET /evaluation` yet. They are labelled "Sample results" in
 * the UI, as the design specifies. Nothing here is invented: every number is
 * read from the JSON files the evaluation harness wrote.
 */
import mockResults from "@/data/sample-eval/kavachbank-mock-detection.json";
import leakage from "@/data/sample-eval/kavachbank-mock-leakage.json";
import type { EvaluationData } from "@/components/Frontier";

interface Overall {
  precision?: number;
  recall?: number;
  f1?: number;
  f1_ci?: number[];
}
interface Arm {
  arm: string;
  provider?: string;
  level?: string | null;
  overall: Overall;
  skipped_reason?: string | null;
}
interface DetectionFile {
  dataset: { name: string; vulnerabilities?: number };
  arms: Arm[];
}
export interface LevelLeak {
  /** Null for a scan of a project, which has no labels to compare its findings with. */
  detection_f1?: number | null;
  /** A rate is null when the attack was not run or does not apply; `reason` says which. */
  identifier?: { subword_rate?: number | null; defined?: number; reason?: string };
  inference?: { evidence_share?: number | null; reason?: string };
  stitching?: { coverage?: number | null; linkability?: number | null; reason?: string };
  canary?: { passed?: boolean; by_category?: Record<string, { checked?: number; occurrences: number }>; seq?: number[] };
}

function armName(a: Arm): string {
  if (a.arm === "engines-only") return "SAST only";
  const [prov, lvl] = a.arm.split("@");
  if (!lvl) return a.arm;
  const p = prov === "mock" ? "Mock" : prov === "agentrouter" ? "AgentRouter" : prov;
  return `SAST + LLM · ${lvl} (${p})`;
}

function bench(file: DetectionFile, label: string) {
  return file.arms
    .filter((a) => a.overall && a.overall.f1 !== undefined)
    .map((a) => ({
      dataset: label,
      arm: armName(a),
      precision: a.overall.precision ?? 0,
      recall: a.overall.recall ?? 0,
      f1: a.overall.f1 ?? 0,
      f1_ci: (a.overall.f1_ci as [number, number] | undefined) ?? undefined,
    }));
}

/** Frontier points, leakage bars, attacker rows and the canary gate from a leakage run's per-level results. */
export function levelViews(levels: Record<string, LevelLeak>): Pick<EvaluationData, "frontier" | "leakage" | "attacks" | "gate"> {
  const by = (f: (v: LevelLeak) => number | null | undefined) =>
    Object.fromEntries(Object.entries(levels).map(([l, v]) => [l, f(v) ?? null])) as Record<string, number | null>;
  return {
    // A point needs an F1; drawing a missing one as 0 would read as a failed detection.
    frontier: Object.entries(levels).flatMap(([lvl, v]) =>
      typeof v.detection_f1 === "number" ? [{ arm: lvl, f1: v.detection_f1, recovery: v.identifier?.subword_rate ?? null }] : [],
    ),
    leakage: Object.entries(levels).map(([level, v]) => ({
      level,
      recovery: v.identifier?.subword_rate ?? null,
      note: typeof v.identifier?.subword_rate === "number" ? (level === "L1" ? "real names are sent" : undefined) : v.identifier?.reason,
    })),
    gate: Object.entries(levels)
      .filter(([, v]) => v.canary !== undefined)
      .map(([level, v]) => ({
        level,
        passed: v.canary?.passed ?? null,
        found: Object.fromEntries(Object.entries(v.canary?.by_category ?? {}).map(([name, row]) => [name, row.occurrences])),
        seq: v.canary?.seq ?? [],
      })),
    attacks: [
      {
        experiment: "Identifier recovery",
        description: "Read the project's own names off the payloads, whole or by their distinctive words",
        by_level: by((v) => v.identifier?.subword_rate),
        reading: "Share of the names in the code that was sent",
      },
      {
        experiment: "Business inference",
        description: "Guess the business sector from words left in the payloads",
        by_level: by((v) => v.inference?.evidence_share),
        reading: "Share of sector evidence visible",
      },
      {
        experiment: "Stitching",
        description: "Link payloads that share a pseudonym and rebuild the code base",
        by_level: by((v) => v.stitching?.linkability),
        reading: "Share of payload pairs that can be linked",
      },
    ],
  };
}

export function sampleEvaluation(): EvaluationData {
  const m = mockResults as unknown as DetectionFile;
  const { levels, zero_leak } = leakage as unknown as { levels: Record<string, LevelLeak>; zero_leak: boolean | null };
  const n = m.dataset.vulnerabilities ?? 0;
  const benchmarks = bench(m, `${m.dataset.name} · ${n} planted · Mock run`);
  const engines = m.arms.find((a) => a.arm === "engines-only");
  const views = levelViews(levels);
  return {
    sample: true,
    benchmarks,
    ...views,
    zeroLeak: zero_leak,
    frontier: [...(engines?.overall.f1 !== undefined ? [{ arm: "SAST only", f1: engines.overall.f1, recovery: 0 }] : []), ...(views.frontier ?? [])],
    note: `${m.dataset.name} (synthetic), ${n} planted vulnerabilities; ${Object.values(levels)[0]?.identifier?.defined ?? "—"} identifiers; mock provider for the leakage runs.`,
  };
}
