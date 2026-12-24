import { useEffect, useRef, useState } from "react";
import { t } from "@/i18n";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { endpoints } from "@/api/endpoints";
import { asEvaluation, Frontier, type EvaluationData, type ExposureRow, type GateLevel } from "@/components/Frontier";
import { rateText } from "@/lib/sampleEval";
import { Button, Content, Empty, ErrorBanner, PageHeader, Skeleton, useToast } from "@/components/ui";
import { useSession } from "@/app/session";

interface EvalJob {
  id: string;
  status: string;
  steps?: { kind: string; status: string; error?: string }[];
}

const pct = (v: number | null | undefined) => (v === null || v === undefined ? "not measured" : `${(v * 100).toFixed(v < 0.1 && v > 0 ? 1 : 0)}%`);

const CATEGORIES: [string, string][] = [
  ["secret", "Secrets"],
  ["pii", "Personal data"],
  ["term", "Business terms"],
  ["identifier", "Original names"],
];

/** The zero-leak gate: occurrences of what must never leave, per level and category. */
export function GateTable({ gate, zeroLeak, arm }: { gate: GateLevel[]; zeroLeak?: boolean | null; arm?: string }) {
  // An ablation can fail the gate when every level passed it, so the verdict of the run counts too.
  const failed = zeroLeak === false || gate.some((g) => g.passed === false);
  const incomplete = !failed && (zeroLeak === null || gate.some((g) => g.passed === null));
  const cell = (g: GateLevel, key: string) => {
    const rate = g.rates?.[key];
    const unseen = g.heldOut?.[key];
    return (
      <>
        {rate ? rateText(rate) : (g.found[key] ?? "not checked")}
        {unseen && <div className="xs faint">unseen: {rateText(unseen)}</div>}
      </>
    );
  };
  return (
    <section className="stack">
      <div className="row between">
        <div>
          <h2 style={{ fontSize: 14, fontWeight: 600 }}>{t("evaluationPage.zero_leak_gate")}</h2>
          {arm && <span className="xs faint">{arm}</span>}
        </div>
        <span className="chip" role="status">
          {failed ? t("evaluationPage.gate_failed") : incomplete ? t("evaluationPage.gate_incomplete") : t("evaluationPage.gate_passed")}
        </span>
      </div>
      <div className="tbl-wrap">
        <table className="tbl">
          <thead>
            <tr>
              <th>{t("evaluationPage.level")}</th>
              {CATEGORIES.map(([key, name]) => (
                <th key={key} className="num">
                  {name}
                </th>
              ))}
              <th>{t("evaluationPage.gate")}</th>
            </tr>
          </thead>
          <tbody>
            {gate.map((g) => (
              <tr key={g.level}>
                <td className="mono">{g.level}</td>
                {CATEGORIES.map(([key]) => (
                  <td key={key} className="num mono">
                    {cell(g, key)}
                  </td>
                ))}
                <td className="wrap sm">
                  {g.passed === false
                    ? `Failed: ledger entries ${g.seq.join(", ")}`
                    : g.passed === null
                      ? "Not checked"
                      : g.level === "L1" && (g.found.identifier ?? 0) > 0
                      ? "Passed: names stay in clear at L1 by definition"
                      : "Passed"}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="xs faint">
        {failed
          ? t("evaluationPage.gate_failed_explained")
          : incomplete
            ? t("evaluationPage.gate_incomplete_explained")
            : t("evaluationPage.gate_explained")}
        {gate.some((g) => g.rates) && ` ${t("evaluationPage.gate_rates_explained")}`}
        {gate.some((g) => g.heldOut) && ` ${t("evaluationPage.gate_held_out_explained")}`}
        {gate.some((g) => g.level === "L1" && (g.found.term ?? 0) > 0) && ` ${t("evaluationPage.gate_l1_terms")}`}
      </p>
    </section>
  );
}

/** How much of the project left, per level: the figures of the privacy attestation. */
export function ExposureTable({ rows }: { rows: ExposureRow[] }) {
  const part = (row: ExposureRow, unit: string) => {
    const s = row.shares[unit];
    return s && s.share !== null ? `${s.disclosed} of ${s.of} (${(s.share * 100).toFixed(1)}%)` : "not measured";
  };
  return (
    <section className="stack">
      <h2 style={{ fontSize: 14, fontWeight: 600 }}>{t("evaluationPage.volume_disclosed")}</h2>
      <div className="tbl-wrap">
        <table className="tbl">
          <thead>
            <tr>
              <th>{t("evaluationPage.level")}</th>
              <th className="num">{t("evaluationPage.files")}</th>
              <th className="num">{t("evaluationPage.functions")}</th>
              <th className="num">{t("evaluationPage.lines")}</th>
              <th className="num">{t("evaluationPage.tokens_sent")}</th>
              <th className="num">{t("evaluationPage.tokens_per_finding")}</th>
              <th className="num">{t("evaluationPage.blocked")}</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row.level}>
                <td className="mono">{row.level}</td>
                {["files", "functions", "lines"].map((unit) => (
                  <td key={unit} className="num mono">
                    {part(row, unit)}
                  </td>
                ))}
                <td className="num mono">{row.tokensSent?.toLocaleString("en-GB") ?? "not measured"}</td>
                <td className="num mono">{row.tokensPerFinding === null ? "not measured" : Math.round(row.tokensPerFinding).toLocaleString("en-GB")}</td>
                <td className="num mono">{row.blocked}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="xs faint">{t("evaluationPage.volume_explained")}</p>
    </section>
  );
}

/** The columns of the attack table: L1, where the most can be read, is shown when it was attacked. */
export function attackLevels(attacks: EvaluationData["attacks"]): string[] {
  const measured = (level: string) => (attacks ?? []).some((a) => typeof a.by_level?.[level] === "number");
  return [...(measured("L1") ? ["L1"] : []), "L2", "L3", "L4"];
}

/** Evaluation (SCREENS.md §17): detection by arm, the frontier and attacker experiments. */
export default function EvaluationPage() {
  const toast = useToast();
  const qc = useQueryClient();
  const { can } = useSession();
  const mayRun = can("settings:write"); // the server runs it for admins only
  const [starting, setStarting] = useState(false);
  // The latest run comes back as `job` on GET /evaluation; poll while it runs.
  const q = useQuery({
    queryKey: ["optional", "evaluation"],
    queryFn: endpoints.evaluation,
    retry: false,
    staleTime: 60_000,
    refetchInterval: (query) => ((query.state.data as { job?: EvalJob } | null)?.job?.status === "running" ? 2000 : false),
  });
  const job = (q.data as { job?: EvalJob | null } | null)?.job ?? null;
  const running = starting || job?.status === "running";
  const seen = useRef<string | null>(null);
  useEffect(() => {
    if (!job) return;
    if (job.status === "running") {
      seen.current = job.id;
    } else if (seen.current === job.id) {
      seen.current = null;
      if (job.status === "completed") toast.success("Evaluation finished", "Detection and leakage results updated from this server's run.");
      else if (job.status === "gate_failed")
        toast.error("Zero-leak gate failed", "The blind run found a planted value in a payload. The gate table names the level, the category and the ledger entries.");
      else toast.error("Evaluation failed", job.steps?.find((st) => st.status === "failed")?.kind ?? "see the server log");
    }
  }, [job, toast]);
  const run = async () => {
    setStarting(true);
    try {
      const started = await endpoints.evaluationRun();
      seen.current = started.id;
      toast.info("Evaluation started", "Detection, then leakage, on the KavachBank sample with the Mock provider. It takes a few minutes.");
      await qc.invalidateQueries({ queryKey: ["optional", "evaluation"] });
    } catch (e) {
      toast.error("Could not start the evaluation", e instanceof Error ? e.message : String(e));
    } finally {
      setStarting(false);
    }
  };
  const measured = asEvaluation(q.data);
  const data: EvaluationData = measured ?? {};
  const bench = data.benchmarks ?? [];
  const isDefault = (arm: string) => /L3/.test(arm) && !/mock/i.test(arm);
  const arms = bench.filter((b) => b.dataset === bench[0]?.dataset);
  const base = arms.find((a) => /sast only/i.test(a.arm));
  const levels = attackLevels(data.attacks);
  const gate = data.gate ?? [];
  const f1s = (data.frontier ?? []).map((p) => p.f1.toFixed(2));
  const flatF1 = f1s.length > 1 && new Set(f1s).size === 1;

  return (
    <Content>
      <PageHeader
        crumbs={[{ label: "Organisation" }, { label: "Evaluation" }]}
        title={t("evaluationPage.evaluation")}
        sub={t("evaluationPage.how_detection_quality_changes_with")}
        actions={
          <>
            {data.sample && <span className="chip">{t("evaluationPage.sample_results_replace_with_your")}</span>}
            <Button
              onClick={run}
              disabled={running || !mayRun}
              title={
                mayRun
                  ? "Runs the detection and leakage evaluation of the KavachBank sample on this server with the Mock provider (nothing leaves the machine)."
                  : "Running the benchmark needs the Admin role."
              }
            >
              {running ? "Running benchmark…" : "Run benchmark"}
            </Button>
          </>
        }
      />
      {q.isLoading ? (
        <div className="card">
          <Skeleton rows={3} />
        </div>
      ) : q.isError ? (
        <ErrorBanner what="The evaluation results could not be loaded." error={q.error} />
      ) : !measured ? (
        <div className="card">
          <Empty title={t("evaluationPage.no_results_on_this_server")}>
            {mayRun ? t("evaluationPage.run_the_benchmark_to_measure") : t("evaluationPage.an_admin_can_run_the")}
          </Empty>
        </div>
      ) : (
        <>
          <section className="stack">
            <div className="row between">
              <h2 style={{ fontSize: 14, fontWeight: 600 }}>{t("evaluationPage.benchmark_results")}</h2>
              <span className="xs faint">{t("evaluationPage.precision_recall_f1_95_bootstrap")}</span>
            </div>
            <div className="tbl-wrap">
              <table className="tbl">
                <thead>
                  <tr>
                    <th>{t("evaluationPage.dataset")}</th>
                    <th>{t("evaluationPage.arm")}</th>
                    <th className="num">{t("evaluationPage.precision")}</th>
                    <th className="num">{t("evaluationPage.recall")}</th>
                    <th className="num">F1</th>
                    <th style={{ width: 220 }}>{t("evaluationPage.f1_with_ci")}</th>
                  </tr>
                </thead>
                <tbody>
                  {bench.map((b, i) => {
                    const sel = isDefault(b.arm);
                    const [lo, hi] = b.f1_ci ?? [b.f1, b.f1];
                    return (
                      <tr key={i} className={sel ? "sel" : undefined}>
                        <td className="sm">{b.dataset}</td>
                        <td className="sm">{sel ? <b>{b.arm}</b> : b.arm}</td>
                        <td className="num mono">{b.precision.toFixed(2)}</td>
                        <td className="num mono">{b.recall.toFixed(2)}</td>
                        <td className="num mono">{sel ? <b>{b.f1.toFixed(2)}</b> : b.f1.toFixed(2)}</td>
                        <td>
                          <div
                            className={`ci-bar${sel ? " acc" : ""}`}
                            style={{ ["--lo" as string]: `${lo * 100}%`, ["--hi" as string]: `${hi * 100}%`, ["--pt" as string]: `calc(${b.f1 * 100}% - 1px)` }}
                            title={`F1 ${b.f1.toFixed(2)}, 95% CI ${lo.toFixed(2)} to ${hi.toFixed(2)}`}
                          >
                            <i className="ci" />
                            <i className="pt" />
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
              {bench.length === 0 && <Empty title={t("evaluationPage.no_benchmark_results_yet")}>{t("evaluationPage.run_the_detection_evaluation_to")}</Empty>}
            </div>
          </section>

          <section className="g g-2">
            <div className="card">
              <div className="card-h">
                <div>
                  <h2>{t("evaluationPage.arms_comparison")}</h2>
                  <p className="sub">F1 on {arms[0]?.dataset.split(" · ")[0] ?? "the dataset"} by arm</p>
                </div>
              </div>
              <div className="stack" style={{ gap: 12 }}>
                {arms.map((a) => {
                  const sel = isDefault(a.arm);
                  const label = /sast only/i.test(a.arm) ? "SAST only" : a.arm.replace("SAST + LLM", "+ LLM");
                  return (
                    <div className="hbar" key={a.arm}>
                      <span className="hb-l">{sel ? <b>{label}</b> : label}</span>
                      <div className="hb-t">
                        <i className={/sast only/i.test(a.arm) ? "base" : sel ? "acc" : undefined} style={{ width: `${a.f1 * 100}%` }} />
                      </div>
                      <span className="hb-v">{sel ? <b>{a.f1.toFixed(2)}</b> : a.f1.toFixed(2)}</span>
                    </div>
                  );
                })}
              </div>
              {base && arms.find((a) => isDefault(a.arm)) && (
                <p className="xs faint" style={{ marginTop: 14 }}>
                  The model review at L3 changes F1 from {base.f1.toFixed(2)} to {arms.find((a) => isDefault(a.arm))!.f1.toFixed(2)} while sending no
                  whole files.
                </p>
              )}
            </div>
            <div className="card">
              <div className="card-h">
                <div>
                  <h2>{t("evaluationPage.privacy_utility_frontier")}</h2>
                  <p className="sub">
                    {t("evaluationPage.f1_against_identifier_recovery_rate")}
                    {data.attackArm ? `. ${data.attackArm}.` : ""}
                  </p>
                </div>
              </div>
              {data.frontier?.length ? <Frontier points={data.frontier} /> : <Empty title={t("evaluationPage.no_frontier_yet")}>{t("evaluationPage.run_the_leakage_evaluation")}</Empty>}
              {flatF1 && (
                <p className="xs faint" style={{ marginTop: 10 }}>
                  Every arm has the same F1 here because the leakage runs use the Mock provider, which does not change verdicts. Only the recovery axis differs
                  between levels.
                </p>
              )}
            </div>
          </section>

          {gate.length > 0 && <GateTable gate={gate} zeroLeak={data.zeroLeak} arm={data.gateArm} />}

          {data.exposure && data.exposure.length > 0 && <ExposureTable rows={data.exposure} />}

          <section className="stack">
            <div className="row between">
              <div>
                <h2 style={{ fontSize: 14, fontWeight: 600 }}>{t("evaluationPage.attacker_experiments")}</h2>
                {data.attackArm && <span className="xs faint">{data.attackArm}</span>}
              </div>
              <span className="xs faint">{t("evaluationPage.simulated_adversary_holding_every_payload")}</span>
            </div>
            <div className="tbl-wrap">
              <table className="tbl">
                <thead>
                  <tr>
                    <th>{t("evaluationPage.experiment")}</th>
                    <th>{t("evaluationPage.what_the_attacker_tries")}</th>
                    {levels.map((l) => (
                      <th key={l} className="num">
                        {l}
                      </th>
                    ))}
                    <th>{t("evaluationPage.reading")}</th>
                  </tr>
                </thead>
                <tbody>
                  {(data.attacks ?? []).map((a) => (
                    <tr key={a.experiment}>
                      <td>
                        <b className="sm">{a.experiment}</b>
                      </td>
                      <td className="wrap sm muted">{a.description}</td>
                      {levels.map((l) => (
                        <td key={l} className="num mono">
                          {pct(a.by_level?.[l])}
                        </td>
                      ))}
                      <td className="wrap sm muted">{a.reading}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <p className="xs faint">
              These rates measure disclosure; they are not a guarantee. Re-run per codebase, as results depend on naming style and code structure.
              {data.note ? ` ${data.note}` : ""}
            </p>
          </section>
        </>
      )}
    </Content>
  );
}
