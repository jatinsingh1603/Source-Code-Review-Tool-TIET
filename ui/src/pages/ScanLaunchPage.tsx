import { useEffect, useMemo, useState } from "react";
import { t } from "@/i18n";
import { useNavigate, useParams, useSearchParams } from "react-router-dom";
import { useCurrentProject } from "@/app/project-context";
import { useProject, useProviders, useProviderSelection, useScans, useSettings, useStartScan, useTestProvider } from "@/api/queries";
import { PRIVACY_LEVELS, type PrivacyLevel, type ProviderTestResult } from "@/api/types";
import { atLeastAsStrict } from "@/lib/format";
import { fmtDate, LEVEL_NAME, scanLabel } from "@/lib/display";
import { egressSummary, reviewRequest } from "@/lib/egress";
import { isFullScan, shortProviderName, sortScans } from "@/lib/domain";
import { Button, Content, ErrorBanner, PageHeader, Skeleton, useToast } from "@/components/ui";
import { ENGINE_GROUPS, STAGES } from "@/lib/pipeline";

/** Scan launch: the live view's left form, unlocked (SCREENS.md §07). */
export default function ScanLaunchPage() {
  const { id } = useParams();
  // "Run again" from a scan passes its level, provider, model and mode, so the form starts from them.
  const [params] = useSearchParams();
  const project = useProject(id);
  const { projects, setCurrentId } = useCurrentProject();
  const providers = useProviders();
  const settings = useSettings();
  const selection = useProviderSelection().data;
  const own = selection?.local;
  const start = useStartScan();
  const test = useTestProvider();
  const toast = useToast();
  const navigate = useNavigate();

  const [level, setLevel] = useState<PrivacyLevel>("L3");
  const [providerId, setProviderId] = useState("");
  const [model, setModel] = useState("");
  const [dryRun, setDryRun] = useState(false);
  // Every code finding goes to the model unless the operator set a limit or the person who starts
  // the scan chooses one. The rest keep their deterministic evidence and can be reviewed one by one
  // from the finding page.
  const [reviewLimit, setReviewLimit] = useState<number | null>(null);
  // Off unless chosen: discovery shows the model code that no finding asked for.
  const [lookFurther, setLookFurther] = useState(0);
  // A diff scan reads the files that changed since the last full scan, or since a git ref.
  const [diff, setDiff] = useState(params.get("mode") === "diff");
  const [wantsRef, setByRef] = useState<boolean | null>(params.get("diff_ref") ? true : null);
  const [diffRef, setDiffRef] = useState(params.get("diff_ref") ?? "");
  const scansQ = useScans(id);
  const [testResult, setTestResult] = useState<ProviderTestResult | null>(null);
  const [ready, setReady] = useState(false);
  const list = useMemo(() => providers.data ?? [], [providers.data]);
  const provider = list.find((p) => p.id === providerId);

  useEffect(() => {
    if (ready || !list.length || settings.isLoading) return;
    const s = settings.data;
    const asked = list.find((p) => p.id === params.get("provider"));
    const def = asked ?? list.find((p) => p.id === s?.default_provider) ?? list.find((p) => p.configured) ?? list[0]!;
    setProviderId(def.id);
    const askedModel = params.get("model");
    setModel(
      asked && askedModel && def.models.includes(askedModel)
        ? askedModel
        : // The server's default model goes with its key, not with one the organisation saved.
          s?.default_provider === def.id && s?.default_model && !def.sealed_key
          ? s.default_model
          : def.default_model ?? def.models[0] ?? "",
    );
    const askedLevel = params.get("level") as PrivacyLevel | null;
    if (askedLevel && PRIVACY_LEVELS.includes(askedLevel)) setLevel(askedLevel);
    else if (s?.default_privacy_level) setLevel(s.default_privacy_level);
    setReady(true);
  }, [list, settings.data, settings.isLoading, ready, params]);

  useEffect(() => {
    if (project.data?.id) setCurrentId(project.data.id);
  }, [project.data?.id, setCurrentId]);

  const floorBlocked = !!provider?.min_level && level !== "L0" && !atLeastAsStrict(level, provider.min_level);
  const summary = egressSummary(level, provider, !dryRun, own, selection?.judges);
  const configuredLimit = provider?.review_limit ?? 0;

  const lastFull = sortScans(scansQ.data ?? []).find(isFullScan);
  // An archive has no history to name a branch of.
  const hasHistory = ["git", "github", "path"].includes(project.data?.source.type ?? "");
  const byRef = hasHistory && (wantsRef ?? (!scansQ.isLoading && !lastFull));
  const baseMissing = diff && (byRef ? !diffRef.trim() : !lastFull);

  const submit = async () => {
    if (!id) return;
    try {
      const scan = await start.mutateAsync({
        projectId: id,
        body: {
          privacy_level: level,
          ...reviewRequest(level, own, { provider: providerId, model: model || undefined, dryRun }),
          ...(diff ? { mode: "diff" as const, ...(byRef ? { diff_ref: diffRef.trim() } : {}) } : {}),
          ...(level === "L0" ? {} : { ...(reviewLimit === null ? {} : { review_limit: reviewLimit }), discovery_limit: lookFurther }),
        },
      });
      toast.success("Scan started", "Opening the live view.");
      navigate(`/scans/${scan.id}`);
    } catch (e) {
      toast.error("Could not start the scan", e instanceof Error ? e.message : undefined);
    }
  };

  const p = project.data;
  if (project.isError) {
    // A stale or mistyped link must not fall back to another project's form.
    return (
      <Content>
        <PageHeader crumbs={[{ label: "Scans", to: "/scans" }, { label: "New scan" }]} title={t("scanLaunchPage.new_scan")} />
        <ErrorBanner what="No scan can be started here." error={project.error} back={{ label: "All projects", to: "/projects" }} />
      </Content>
    );
  }
  return (
    <Content>
      <PageHeader crumbs={[{ label: p?.name ?? "Project", to: "/" }, { label: "Scans", to: "/scans" }, { label: "New scan" }]} title={t("scanLaunchPage.new_scan")} />
      <section className="g g-side-l">
        <form
          className="card stack s16"
          aria-label={t("scanLaunchPage.scan_configuration")}
          onSubmit={(e) => {
            e.preventDefault();
            void submit();
          }}
        >
          <div className="row between">
            <h2>{t("scanLaunchPage.launch_settings")}</h2>
          </div>
          <div className="fld">
            <label htmlFor="sc-t">{t("scanLaunchPage.target")}</label>
            <select id="sc-t" className="inp" value={id} onChange={(e) => navigate(`/projects/${e.target.value}/scan`)}>
              {projects.map((x) => (
                <option key={x.id} value={x.id}>
                  {x.name}
                </option>
              ))}
            </select>
          </div>
          <div className="fld">
            <span className="lbl" id="sc-mode">
              Mode
            </span>
            <div className="seg" role="group" aria-labelledby="sc-mode">
              <button className={diff ? undefined : "on"} type="button" aria-pressed={!diff} onClick={() => setDiff(false)}>
                {t("scanLaunchPage.mode_full")}
              </button>
              <button className={diff ? "on" : undefined} type="button" aria-pressed={diff} onClick={() => setDiff(true)}>
                {t("scanLaunchPage.mode_diff")}
              </button>
            </div>
            <span className="xs faint">{diff ? t("scanLaunchPage.mode_diff_means") : t("scanLaunchPage.mode_full_means")}</span>
          </div>
          {diff && (
            <>
              <div className="fld">
                <label htmlFor="sc-base">{t("scanLaunchPage.compared_with")}</label>
                <select id="sc-base" className="inp" value={byRef ? "ref" : "scan"} onChange={(e) => setByRef(e.target.value === "ref")}>
                  <option value="scan">{lastFull ? t("scanLaunchPage.the_last_full_scan", { scan: scanLabel(lastFull.id), date: fmtDate(lastFull.finished_at) }) : t("scanLaunchPage.no_full_scan_yet")}</option>
                  {hasHistory && <option value="ref">{t("scanLaunchPage.a_branch_tag_or_commit")}</option>}
                </select>
              </div>
              {byRef && (
                <div className="fld">
                  <label htmlFor="sc-ref">{t("scanLaunchPage.branch_tag_or_commit")}</label>
                  <input id="sc-ref" className="inp mono" maxLength={255} value={diffRef} placeholder="main" onChange={(e) => setDiffRef(e.target.value)} />
                </div>
              )}
              {!byRef && !scansQ.isLoading && !lastFull && <div className="banner warn sm">{t("scanLaunchPage.run_a_full_scan_first")}</div>}
            </>
          )}
          <div className="fld">
            <label htmlFor="sc-b">{t("scanLaunchPage.source")}</label>
            <input
              id="sc-b"
              className="inp mono"
              readOnly
              value={p ? p.source.ref ?? (p.source as { upload_name?: string }).upload_name ?? p.source.path ?? p.source.url ?? p.source.type : ""}
            />
          </div>
          <div className="fld">
            <label htmlFor="sc-l">{t("scanLaunchPage.privacy_level")}</label>
            <select id="sc-l" className="inp" value={level} onChange={(e) => setLevel(e.target.value as PrivacyLevel)}>
              {PRIVACY_LEVELS.map((l) => (
                <option key={l} value={l}>
                  {l} · {LEVEL_NAME[l]}
                  {l === "L3" ? " (default)" : ""}
                </option>
              ))}
            </select>
          </div>
          <div className="g" style={{ gridTemplateColumns: "repeat(2, minmax(0, 1fr))", gap: 10 }}>
            <div className="fld">
              <label htmlFor="sc-p">{t("scanLaunchPage.provider")}</label>
              <select
                id="sc-p"
                className="inp"
                value={providerId}
                disabled={level === "L0"}
                onChange={(e) => {
                  const x = list.find((y) => y.id === e.target.value);
                  setProviderId(e.target.value);
                  setModel(x?.default_model ?? x?.models[0] ?? "");
                  setTestResult(null);
                }}
              >
                {list.map((x) => (
                  <option key={x.id} value={x.id} disabled={!x.configured} title={x.name}>
                    {shortProviderName(x.name)}
                    {x.configured ? "" : x.key_refs?.length ? " · no key" : " · not configured"}
                  </option>
                ))}
              </select>
            </div>
            <div className="fld">
              <label htmlFor="sc-m">{t("scanLaunchPage.model")}</label>
              <select id="sc-m" className="inp" value={model} disabled={level === "L0" || !provider?.models.length} onChange={(e) => setModel(e.target.value)}>
                {!provider?.models.length && <option value="">{t("scanLaunchPage.default")}</option>}
                {provider?.models.map((m) => (
                  <option key={m} value={m}>
                    {m}
                  </option>
                ))}
              </select>
            </div>
          </div>
          <div className="fld">
            <label htmlFor="sc-r">{t("scanLaunchPage.model_review")}</label>
            <select id="sc-r" className="inp" value={reviewLimit ?? ""} disabled={level === "L0"} onChange={(e) => setReviewLimit(e.target.value === "" ? null : Number(e.target.value))}>
              <option value="">{configuredLimit ? t("scanLaunchPage.configured_limit", { count: configuredLimit }) : t("scanLaunchPage.every_candidate_default")}</option>
              <option value={3}>{t("scanLaunchPage.quick_review_3_most_severe")}</option>
              <option value={8}>{t("scanLaunchPage.the_8_most_severe")}</option>
              <option value={20}>{t("scanLaunchPage.the_20_most_severe_candidates")}</option>
              {configuredLimit > 0 && <option value={0}>{t("scanLaunchPage.every_candidate")}</option>}
            </select>
            <span className="xs faint">
              {level === "L0"
                ? "No model at L0."
                : reviewLimit || (reviewLimit === null && configuredLimit)
                  ? t("scanLaunchPage.limit_means")
                  : t("scanLaunchPage.no_limit_means")}
            </span>
          </div>
          <div className="fld">
            <label htmlFor="sc-d">{t("scanLaunchPage.look_for_issues")}</label>
            <select id="sc-d" className="inp" value={level === "L0" ? 0 : lookFurther} disabled={level === "L0"} aria-describedby="sc-d-n" onChange={(e) => setLookFurther(Number(e.target.value))}>
              <option value={0}>{t("scanLaunchPage.look_off")}</option>
              <option value={5}>{t("scanLaunchPage.look_5")}</option>
              <option value={10}>{t("scanLaunchPage.look_10")}</option>
              <option value={20}>{t("scanLaunchPage.look_20")}</option>
            </select>
            <span className="xs faint" id="sc-d-n">
              {lookFurther && level !== "L0"
                ? t("scanLaunchPage.look_discloses", { count: lookFurther, level })
                : t("scanLaunchPage.look_off_means")}
            </span>
          </div>
          {floorBlocked && (
            <div className="banner warn sm">
              {provider?.name} needs {provider?.min_level} or stricter. Choose a stricter level or another provider.
            </div>
          )}
          <div className="stack s6">
            <span className="lbl">{t("scanLaunchPage.engines")}</span>
            <span className="row">
              {ENGINE_GROUPS.map((g) => (
                <span key={g} className="chip on">
                  {g}
                </span>
              ))}
            </span>
            <span className="xs faint">{t("scanLaunchPage.every_installed_engine_runs_on")}</span>
          </div>
          <div className="hr" />
          <label className="swrow">
            <input type="checkbox" className="sw" checked={dryRun || (level === "L0" && !own)} disabled={level === "L0" && !own} onChange={(e) => setDryRun(e.target.checked)} />{" "}
            No-send (dry run)
          </label>
          <div className="row">
            <Button variant="primary" type="submit" loading={start.isPending} disabled={!ready || floorBlocked || !id || baseMissing}>
              Start scan
            </Button>
            {level !== "L0" && provider && (
              <Button
                size="sm"
                variant="ghost"
                loading={test.isPending}
                onClick={async () => {
                  setTestResult(null);
                  try {
                    setTestResult(await test.mutateAsync({ id: providerId, model: model || undefined }));
                  } catch (err) {
                    setTestResult({ ok: false, latency_ms: 0, model, message: err instanceof Error ? err.message : "Test failed" });
                  }
                }}
              >
                Test provider
              </Button>
            )}
          </div>
          {testResult && (
            <span className={`xs ${testResult.ok ? "okc" : "badc"}`}>
              {testResult.ok ? `Reachable · ${testResult.latency_ms} ms` : `Not reachable · ${testResult.message}`}
            </span>
          )}
        </form>

        <div className="stack s16">
          <div className="card stack s16">
            <div className="row between">
              <h2>{t("scanLaunchPage.pipeline")}</h2>
              <span className="sub">{t("scanLaunchPage.not_started")}</span>
            </div>
            <div className="bar">
              <i style={{ width: "0%" }} />
            </div>
            <div className="pipe-wrap" tabIndex={0} role="region" aria-label={t("scanLaunchPage.pipeline_stages")}>
              <div className="pipe">
                {STAGES.map((s) => (
                  <div key={s.n} className={`stage wait${s.guard ? " guardz" : ""}`}>
                    <span className="sn">{s.n}</span>
                    <span className="st-t">{s.title}</span>
                    <span className={`loc${s.n === "05" ? " rem" : ""}`}>{s.n === "05" ? (level === "L0" ? (own ? "Local model" : "Off at L0") : provider?.local ? "Local model" : "Remote or local") : s.n === "09" ? "Optional" : "Local"}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
          <div className="card stack">
            <h2>What leaves at {level}</h2>
            {!ready ? (
              <Skeleton />
            ) : (
              <>
                <p className="sm">
                  <b>{summary.title}.</b> <span className="muted">{summary.body}</span>
                </p>
                {summary.remains && <p className="xs faint">{summary.remains}</p>}
              </>
            )}
            <div className="note">
              <b>{t("scanLaunchPage.what_this_does_not_cover")}</b>
              <ul>
                <li>{t("scanLaunchPage.at_l2_and_l3_control")}</li>
                <li>{t("scanLaunchPage.the_leak_check_is_verbatim")}</li>
              </ul>
            </div>
          </div>
        </div>
      </section>
    </Content>
  );
}
