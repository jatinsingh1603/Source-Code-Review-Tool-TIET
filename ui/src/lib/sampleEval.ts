/**
 * The committed evaluation results (docs/research/results, copied to
 * src/data/sample-eval so the Docker build, which sees only ui/, can bundle
 * them; tests/sample-eval.test.ts keeps the copies identical), for the hosted
 * preview's `GET /evaluation`. They are labelled "Sample results" there. The
 * dashboard of a server shows that server's own runs or none. Nothing here is
 * invented: every number is read from the JSON files the evaluation harness
 * wrote.
 */
import mockResults from "@/data/sample-eval/kavachbank-mock-detection.json";
import leakage from "@/data/sample-eval/kavachbank-mock-leakage.json";
import supplied from "@/data/sample-eval/kavachbank-mock-leakage-supplied.json";
import type { EvaluationData, ExposureRow } from "@/components/Frontier";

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
/** An attack by a model. Without `run` nobody was asked to carry it out. */
interface ModelAttack {
  run?: { provider: string; model: string };
}
export interface LevelLeak {
  /** Null for a scan of a project, which has no labels to compare its findings with. */
  detection_f1?: number | null;
  /** A rate is null when the attack was not run or does not apply; `reason` says which. */
  identifier?: { subword_rate?: number | null; defined?: number; reason?: string };
  inference?: { evidence_share?: number | null; reason?: string };
  stitching?: { coverage?: number | null; linkability?: number | null; reason?: string; graph?: { call_edges?: { recall?: number | null } } | null };
  "model-identifier"?: ModelAttack & { exact?: number | null };
  "model-domain"?: ModelAttack & { sector_top1?: number | null };
  "model-reconstruction"?: ModelAttack & { ngram?: number | null };
  reidentification?: { top1_rate?: number | null };
  canary?: {
    passed?: boolean;
    by_category?: Record<string, { checked?: number; occurrences: number }>;
    /** Null for a stored scan, whose planted values nobody knows. */
    rates?: Record<string, LeakRate> | null;
    /** The same for the values made up when the run started; absent in results of older versions. */
    held_out?: Record<string, LeakRate> | null;
    seq?: number[];
  };
  exposure?: {
    shares?: Record<string, { disclosed: number; of: number; share: number | null }> | null;
    tokens_sent?: number;
    tokens_per_finding?: number | null;
    blocked_by_code?: Record<string, { count: number; share: number }>;
  };
}
/** Leaked values of those that could leak, with the exact 95 percent interval. */
export interface LeakRate {
  count: number;
  of: number;
  ci95?: number[] | null;
}
/** What the privacy layer was told of the planted business terms. */
export interface ArmLabel {
  dictionary: string;
  label: string;
}
export interface LeakageFile {
  arm?: ArmLabel | null;
  levels?: Record<string, LevelLeak>;
  zero_leak?: boolean | null;
}

const percent = (v: number) => `${(v * 100).toFixed(1)}%`;

/** "0 of 12 (at most 26.5%)": a count of zero says how high the rate can still be. */
export function rateText(r: LeakRate): string {
  if (r.of === 0) return "none to check";
  const [lo, hi] = r.ci95 ?? [];
  if (lo === undefined || hi === undefined) return `${r.count} of ${r.of}`;
  return r.count === 0 ? `0 of ${r.of} (at most ${percent(hi)})` : `${r.count} of ${r.of} (${percent(lo)} to ${percent(hi)})`;
}

/** What an arm means, in the words of the evaluation guide. */
export function armText(arm: ArmLabel | null | undefined): string | undefined {
  if (!arm) return undefined;
  if (arm.dictionary === "none") return "Blind: the tool was told of no business term";
  if (arm.dictionary === "supplied") return "Supplied: every planted business term was listed";
  return "The terms this project lists";
}

/** Whether an attack was run: none is after a failed gate. */
export function attacked(levels: Record<string, LevelLeak> | undefined): boolean {
  return Object.values(levels ?? {}).some((v) => typeof v.identifier?.subword_rate === "number");
}

/** The gate and the volume come from the blind run; attacks from it too, unless its gate stopped them. */
export function leakageViews(blind: LeakageFile, other?: LeakageFile | null): Partial<EvaluationData> {
  const source = attacked(blind.levels) || !other ? blind : other;
  const views = levelViews(source.levels ?? {});
  return {
    ...views,
    gate: levelViews(blind.levels ?? {}).gate,
    gateArm: armText(blind.arm),
    attackArm: armText(source.arm),
    exposure: exposureRows(blind.levels ?? {}),
  };
}

function exposureRows(levels: Record<string, LevelLeak>): ExposureRow[] {
  return Object.entries(levels).flatMap(([level, v]) =>
    v.exposure
      ? [
          {
            level,
            shares: v.exposure.shares ?? {},
            tokensSent: v.exposure.tokens_sent ?? null,
            tokensPerFinding: v.exposure.tokens_per_finding ?? null,
            blocked: Object.values(v.exposure.blocked_by_code ?? {}).reduce((sum, code) => sum + code.count, 0),
          },
        ]
      : [],
  );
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
        rates: v.canary?.rates ?? undefined,
        heldOut: v.canary?.held_out ?? undefined,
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
      {
        experiment: "Project recognition",
        description: "Pick this project among public ones from a single payload, holding the code of all of them",
        by_level: by((v) => v.reidentification?.top1_rate),
        reading: "Share of payloads that point to the project first",
      },
      {
        experiment: "Call graph",
        description: "Rebuild which function calls which from the names that payloads share",
        by_level: by((v) => v.stitching?.graph?.call_edges?.recall),
        reading: "Share of the project's calls found",
      },
      ...modelAttacks(levels, by),
    ],
  };
}

/** The attacks by a model, each naming who carried it out; none when no attacker was asked. */
function modelAttacks(
  levels: Record<string, LevelLeak>,
  by: (f: (v: LevelLeak) => number | null | undefined) => Record<string, number | null>,
): NonNullable<EvaluationData["attacks"]> {
  const run = Object.values(levels).flatMap((v) => [v["model-identifier"]?.run, v["model-domain"]?.run, v["model-reconstruction"]?.run]).find(Boolean);
  if (!run) return [];
  const who = run.provider === "offline" ? "An offline baseline, which is no model," : `The model ${run.model} (${run.provider})`;
  return [
    {
      experiment: "Names guessed",
      description: `${who} guesses the original name behind each pseudonym`,
      by_level: by((v) => v["model-identifier"]?.exact),
      reading: "Share of the names guessed right",
    },
    {
      experiment: "Sector guessed",
      description: `${who} names the business sector of the code`,
      by_level: by((v) => v["model-domain"]?.sector_top1),
      reading: "Share of the tries that name the right sector first",
    },
    {
      experiment: "Code rewritten",
      description: `${who} writes the original code of a payload`,
      by_level: by((v) => v["model-reconstruction"]?.ngram),
      reading: "Similarity to the original; a payload sent unchanged has some already",
    },
  ];
}

export function sampleEvaluation(): EvaluationData {
  const m = mockResults as unknown as DetectionFile;
  const blind = leakage as unknown as LeakageFile;
  const n = m.dataset.vulnerabilities ?? 0;
  const benchmarks = bench(m, `${m.dataset.name} · ${n} planted · Mock run`);
  const engines = m.arms.find((a) => a.arm === "engines-only");
  const listed = supplied as unknown as LeakageFile;
  const views = leakageViews(blind, listed);
  const names = Object.values(listed.levels ?? {})[0]?.identifier?.defined;
  return {
    sample: true,
    benchmarks,
    ...views,
    zeroLeak: blind.zero_leak,
    frontier: [...(engines?.overall.f1 !== undefined ? [{ arm: "SAST only", f1: engines.overall.f1, recovery: 0 }] : []), ...(views.frontier ?? [])],
    note: `${m.dataset.name} (synthetic), ${n} planted vulnerabilities; ${names ?? "no"} identifiers; mock provider for the leakage runs.`,
  };
}
