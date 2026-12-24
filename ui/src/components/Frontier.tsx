import { leakageViews, type ArmLabel, type LeakageFile, type LeakRate, type LevelLeak } from "@/lib/sampleEval";

/** A point of the privacy-utility frontier: detection F1 against identifier recovery. */
export interface FrontierPoint {
  arm: string;
  f1: number;
  /** Identifier recovery rate, 0..1; null when it was not measured. */
  recovery: number | null;
}
type Measured = FrontierPoint & { recovery: number };

/** The ends the recovery axis may have, in percent: the smallest that holds the levels below half. */
const AXIS_ENDS = [10, 20, 50];

/**
 * Privacy-utility frontier (SCREENS.md §11). Scales: x from 0 to 10%, or to 20 or
 * 50% when a point needs it, y = 200 − (F1 − 0.5) × 360 (0.5 to 1.0; the design's
 * 0.9 top is raised because measured F1 can exceed it). Points beyond the axis are
 * noted as off chart, and points without a recovery rate as not measured.
 */
export function Frontier({ points }: { points: FrontierPoint[] }) {
  const measured = points.filter((p): p is Measured => p.recovery !== null);
  const unmeasured = points.filter((p) => p.recovery === null);
  const widest = Math.max(0, ...measured.map((p) => p.recovery * 100).filter((r) => r <= 50));
  const end = AXIS_ENDS.find((e) => widest <= e) ?? 50;
  const x = (r: number) => 48 + (Math.min(end, r * 100) * 452) / end;
  const y = (f: number) => 200 - (Math.max(0.5, Math.min(1, f)) - 0.5) * 360;
  const on = measured.filter((p) => p.recovery * 100 <= end);
  const off = measured.filter((p) => p.recovery * 100 > end);
  const sorted = [...on].sort((a, b) => a.recovery - b.recovery);
  const label = sorted.map((p) => `${p.arm} F1 ${p.f1.toFixed(2)} at ${(p.recovery * 100).toFixed(1)}% recovery`).concat(unmeasured.map((p) => `${p.arm} F1 ${p.f1.toFixed(2)}, recovery not measured`)).join("; ");
  return (
    <svg viewBox="0 0 520 240" role="img" aria-label={label} style={{ width: "100%", height: "auto", fontFamily: "'IBM Plex Sans', sans-serif" }}>
      <line x1="48" y1="200" x2="500" y2="200" style={{ stroke: "var(--border-strong)" }} />
      <line x1="48" y1="20" x2="48" y2="200" style={{ stroke: "var(--border-strong)" }} />
      <line x1="48" y1="110" x2="500" y2="110" style={{ stroke: "var(--border)", strokeDasharray: "3 3" }} />
      <line x1="48" y1="20" x2="500" y2="20" style={{ stroke: "var(--border)", strokeDasharray: "3 3" }} />
      <text x="40" y="204" textAnchor="end" style={{ fontSize: 11, fill: "var(--faint)" }}>
        0.5
      </text>
      <text x="40" y="114" textAnchor="end" style={{ fontSize: 11, fill: "var(--faint)" }}>
        0.75
      </text>
      <text x="40" y="24" textAnchor="end" style={{ fontSize: 11, fill: "var(--faint)" }}>
        1.0
      </text>
      <text x="48" y="222" textAnchor="middle" style={{ fontSize: 11, fill: "var(--faint)" }}>
        0%
      </text>
      <text x="274" y="222" textAnchor="middle" style={{ fontSize: 11, fill: "var(--faint)" }}>
        {end / 2}%
      </text>
      <text x="500" y="222" textAnchor="end" style={{ fontSize: 11, fill: "var(--faint)" }}>
        {end}%
      </text>
      <text x="274" y="238" textAnchor="middle" style={{ fontSize: 11, fill: "var(--muted)" }}>
        identifier recovery rate
      </text>
      <polyline
        points={sorted.map((p) => `${x(p.recovery).toFixed(0)},${y(p.f1).toFixed(0)}`).join(" ")}
        style={{ fill: "none", stroke: "var(--accent)", strokeWidth: 1.5 }}
      />
      {sorted.map((p, i) => {
        const base = /sast only/i.test(p.arm);
        const def = /L3/.test(p.arm);
        const cx = x(p.recovery);
        const cy = y(p.f1);
        // Points whose labels would collide (close in x, same height) get their labels stacked.
        const dup = sorted
          .slice(0, i)
          .filter((q) => !/sast only/i.test(q.arm) && Math.abs(x(q.recovery) - cx) < 110 && Math.abs(y(q.f1) - cy) < 14).length;
        return (
          <g key={p.arm}>
            <circle
              cx={cx}
              cy={cy}
              r={def ? 5 : 4}
              style={base ? { fill: "var(--surface)", stroke: "var(--text)", strokeWidth: 1.5 } : { fill: def ? "var(--text)" : "var(--accent)" }}
            />
            <text
              x={cx > 380 ? cx - 8 : cx + 8}
              textAnchor={cx > 380 ? "end" : "start"}
              y={base ? cy + 16 + dup * 14 : cy - 7 - dup * 14}
              style={def ? { fontSize: 12, fontWeight: 600, fill: "var(--text)" } : { fontSize: 11, fill: "var(--muted)" }}
            >
              {p.arm}
              {def ? " default" : ""} · {p.f1.toFixed(2)}
            </text>
          </g>
        );
      })}
      {off.length > 0 && (
        <text x="496" y="88" textAnchor="end" style={{ fontSize: 11, fill: "var(--faint)" }}>
          {off.map((p) => p.arm).join(", ")} at {Math.round(off[0]!.recovery * 100)}% → off chart
        </text>
      )}
      {unmeasured.length > 0 && (
        <text x="496" y="104" textAnchor="end" style={{ fontSize: 11, fill: "var(--faint)" }}>
          {unmeasured.map((p) => p.arm).join(", ")}: recovery not measured
        </text>
      )}
    </svg>
  );
}

/** Evaluation results as the design needs them (`GET /evaluation`, an API gap). */
export interface EvaluationData {
  sample?: boolean;
  benchmarks?: { dataset: string; arm: string; precision: number; recall: number; f1: number; f1_ci?: [number, number] }[];
  frontier?: FrontierPoint[];
  attacks?: { experiment: string; description?: string; by_level?: Record<string, number | null>; reading?: string }[];
  leakage?: { level: string; recovery: number | null; note?: string }[];
  /** The zero-leak gate per level: occurrences by category, and the ledger entries that failed it. */
  gate?: GateLevel[];
  /** The verdict over the levels and the ablations; null when a payload could not be checked. */
  zeroLeak?: boolean | null;
  /** What the tool was told of the planted business terms, for the gate and for the attacks. */
  gateArm?: string;
  attackArm?: string;
  /** How much of the project the payloads showed, per level. */
  exposure?: ExposureRow[];
  note?: string;
}
export interface ExposureRow {
  level: string;
  shares: Record<string, { disclosed: number; of: number; share: number | null }>;
  tokensSent: number | null;
  tokensPerFinding: number | null;
  blocked: number;
}
export interface GateLevel {
  level: string;
  passed: boolean | null;
  found: Record<string, number>;
  /** Leaked planted values of those in the code that was sent; missing for a stored scan. */
  rates?: Record<string, LeakRate>;
  /** The same for the values made up when the run started, which the tool cannot have been built around. */
  heldOut?: Record<string, LeakRate>;
  seq: number[];
}

interface ServerEvaluation {
  available?: boolean;
  sample?: boolean;
  benchmarks?: { dataset: string; arm: string; level?: string | null; provider?: string | null; precision?: number | null; recall?: number | null; f1?: number | null; f1_ci?: [number, number] | null; skipped_reason?: string | null }[];
  zero_leak?: boolean | null;
  leakage?: {
    dataset?: { name?: string; synthetic?: boolean } | null;
    results?: { arm?: ArmLabel | null; levels?: Record<string, LevelLeak>; provider?: string | null; scan?: { id?: string } | null };
  } | null;
  leakage_supplied?: { results?: LeakageFile } | null;
}

const PROVIDER_NAME: Record<string, string> = { mock: "Mock", replay: "Replay", agentrouter: "AgentRouter" };

/** What a leakage result is about, as its file states it. */
function subject(leakage: NonNullable<ServerEvaluation["leakage"]>): string {
  const { dataset, results } = leakage;
  if (dataset?.name) return `${dataset.name}${dataset.synthetic ? " (synthetic)" : ""}`;
  return results?.scan?.id ? `Stored scan ${results.scan.id}` : "Leakage evaluation";
}

/** The server's `GET /evaluation`, or null when it has no results yet (`available: false`). */
export function asEvaluation(d: unknown): EvaluationData | null {
  if (!d || typeof d !== "object") return null;
  const s = d as ServerEvaluation;
  if (s.available === false) return null;
  // Only the hosted preview answers with sample results, already in this shape and labelled.
  if (s.sample) return d as EvaluationData;
  const benchmarks = (s.benchmarks ?? [])
    .filter((b) => typeof b.f1 === "number")
    .map((b) => ({
      dataset: `${b.dataset} · this server's run`,
      arm:
        b.arm === "engines-only"
          ? "SAST only"
          : b.level
            ? `SAST + LLM · ${b.level}${b.provider ? ` (${PROVIDER_NAME[b.provider] ?? b.provider})` : ""}`
            : b.arm,
      precision: b.precision ?? 0,
      recall: b.recall ?? 0,
      f1: b.f1 ?? 0,
      f1_ci: b.f1_ci ?? undefined,
    }));
  const blind = s.leakage?.results ?? {};
  const listed = s.leakage_supplied?.results;
  const views = leakageViews(blind, listed);
  const base = benchmarks.find((b) => b.arm === "SAST only");
  const ran = s.leakage?.results?.provider;
  const defined = [...Object.values(blind.levels ?? {}), ...Object.values(listed?.levels ?? {})].find((v) => v.identifier?.defined)?.identifier?.defined;
  return {
    sample: false,
    benchmarks,
    ...views,
    zeroLeak: s.zero_leak,
    frontier: [...(base ? [{ arm: "SAST only", f1: base.f1, recovery: 0 }] : []), ...(views.frontier ?? [])],
    note: s.leakage
      ? `${subject(s.leakage)}${defined ? `; ${defined} identifiers` : ""}${ran ? `; ${PROVIDER_NAME[ran] ?? ran} provider` : ""}; run on this server.`
      : undefined,
  };
}
