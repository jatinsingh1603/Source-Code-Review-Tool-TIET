import { useMemo, useRef, useState } from "react";
import { t } from "@/i18n";
import { reviewRequest } from "@/lib/egress";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { useQueryClient } from "@tanstack/react-query";
import { useCurrentProject } from "@/app/project-context";
import { useShell } from "@/app/shell-context";
import { qk, useCreateProject, useIntake, useOptional, usePolicy, useProject, useProviders, useProviderSelection, useSettings, useStartScan } from "@/api/queries";
import { endpoints, uploadArchive } from "@/api/endpoints";
import type { PrivacyLevel, Project, ProviderInfo, SourceType } from "@/api/types";
import { atLeastAsStrict } from "@/lib/format";
import { L1_SENDS_TERMS } from "@/lib/egress";
import { fmtInt, languageLabel, LEVEL_BARS, LEVEL_NAME } from "@/lib/display";
import { ENGINE_GROUPS } from "@/lib/pipeline";
import { policyDoc } from "@/lib/policy";
import { megabytes, suggestName, validateGithubRepository, validateGitUrl } from "@/lib/validate";
import { Bar, Button, Content, ErrorBanner, Icon, Skeleton, useToast } from "@/components/ui";

const STEPS = ["Connect repository", "Detect inventory", "Privacy level", "Provider", "Consent and launch"];

const LEVEL_CARDS: { l: PrivacyLevel; title: string; sub: string }[] = [
  { l: "L0", title: "Local only", sub: "Nothing leaves. Local model or deterministic engines." },
  { l: "L1", title: "Redacted", sub: "Secrets and PII redacted. Names and unlisted business terms are sent." },
  { l: "L2", title: "Pseudonymised", sub: "L1, plus identifiers, strings and comments renamed." },
  { l: "L3", title: "Minimal slice", sub: "L2, but only the vulnerability-relevant slice." },
  { l: "L4", title: "Facts only", sub: "No code: abstract facts and one fixed question per candidate." },
];

const LEAVES: Record<PrivacyLevel, [string, string]> = {
  L0: ["Nothing. No network connection is opened.", "All code, secrets, identifiers and comments.\nVault and ledger."],
  L1: ["Source files with secrets and PII replaced by typed placeholders.\nReal identifiers, strings, comments and every business term that is not listed or recognised.", "Secret values and PII.\nVault and ledger."],
  L2: ["Source files with identifiers, strings and comments pseudonymised.\nControl flow and literal shapes.", "Secrets, PII, real names and business terms.\nVault mapping pseudonyms back."],
  L3: ["Only the lines on the source-to-sink slice, pseudonymised.\nControl flow and public API names in that slice.", "Whole files, secrets, PII, real names and business terms.\nEverything outside the slice."],
  L4: [
    "Sends abstract data-flow facts and one fixed question per candidate, never code. A candidate whose facts cannot be proven closed is withheld.",
    "All source code, names and literals.\nVault and ledger.",
  ],
};

const FULL = new Set(["python", "javascript", "typescript"]);

function providerChip(p: ProviderInfo, def?: string): string {
  if (p.id === def) return "Default";
  if (p.kind === "mock" || p.kind === "replay") return "Offline";
  if (p.local) return "Self-hosted";
  return "BYO key";
}

function providerSub(p: ProviderInfo): string {
  if (p.kind === "mock") return "Offline · no key. Deterministic verdicts for dry runs and CI.";
  if (p.kind === "replay") return "Replays recorded verdicts. No key.";
  if (p.sealed_key === "set") return "Uses the key saved for this organisation.";
  if (p.key_refs?.length) return `Key reference: ${p.key_refs.join(", ")}${p.configured ? "" : " · missing"}`;
  if (p.local) return `${p.models.slice(0, 4).join(", ") || "Models"} on your hardware.`;
  return p.host ?? p.kind;
}

/** Set up a project (SCREENS.md §05): a five-step wizard ending in a scan. */
export default function OnboardingPage() {
  const [params, setParams] = useSearchParams();
  const step = Math.min(5, Math.max(1, Number(params.get("step") ?? 1) || 1));
  const setStep = (n: number) => {
    const p = new URLSearchParams(params);
    p.set("step", String(n));
    // A new history entry per step, so the browser's Back returns to the previous step.
    setParams(p);
  };
  const navigate = useNavigate();
  const toast = useToast();
  const qc = useQueryClient();
  const { projects, setCurrentId } = useCurrentProject();
  const existingSample = projects.find((p) => p.source.type === "sample");
  const settings = useSettings().data;
  const providersQ = useProviders();
  const policy = usePolicy().data;
  const create = useCreateProject();
  const start = useStartScan();

  const intakeQ = useIntake();
  const intake = intakeQ.data;
  // Until a source is chosen: a folder for those who may read one, an upload for everyone else.
  const [chosenType, setType] = useState<SourceType | null>(null);
  const type: SourceType = chosenType ?? (intake?.path.available ? "path" : "upload");
  const [name, setName] = useState("");
  const [path, setPath] = useState("");
  const [url, setUrl] = useState("");
  const [ref, setRef] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [progress, setProgress] = useState<number | null>(null);
  const uploadAbort = useRef<AbortController | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [projectId, setProjectId] = useState<string | null>(params.get("project"));
  const project = useProject(projectId ?? undefined).data;
  // Level and provider live in the URL, so a reload or a settings refetch keeps the choice made.
  const paramLevel = params.get("level") as PrivacyLevel | null;
  const level: PrivacyLevel = paramLevel && paramLevel in LEAVES ? paramLevel : settings?.default_privacy_level ?? "L3";
  const providerId = params.get("provider") ?? settings?.default_provider ?? "";
  const setChoice = (key: "level" | "provider", value: string) => {
    const p = new URLSearchParams(params);
    p.set(key, value);
    setParams(p, { replace: true });
  };
  const setLevel = (l: PrivacyLevel) => setChoice("level", l);
  const setProviderId = (id: string) => setChoice("provider", id);
  const [consent, setConsent] = useState(false);
  const [dryRun, setDryRun] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);

  useShell({ projectPill: project?.name ?? "New project", projectIcon: true, levelPill: `${level} · ${LEVEL_NAME[level]}` });

  const providers = providersQ.data ?? [];
  const own = useProviderSelection().data?.local;
  const provider = providers.find((p) => p.id === providerId);
  const belowFloor = !!provider?.min_level && level !== "L0" && !atLeastAsStrict(level, provider.min_level);
  const doc = policyDoc(policy);

  /** The name used when the field is left empty: the folder, repository or archive name. */
  const suggestedName = suggestName(type, path, url, file);

  /** Step 1 → 2 creates the project (and uploads the archive). */
  const connect = async () => {
    setErr(null);
    // Check the source first: it is what a newcomer fills in, and the name can be derived from it.
    if (type === "git") {
      const g = validateGitUrl(url, intake?.git.hosts);
      if (g) return setErr(g);
    }
    if (type === "github") {
      const g = validateGithubRepository(url);
      if (g) return setErr(g);
    }
    if (type === "path" && !path.trim()) return setErr("Enter the folder's absolute path on the server.");
    if (type === "upload") {
      if (!file) return setErr("Choose an archive to upload.");
      if (!intake) return;
      if (file.size > intake.upload.max_bytes)
        return setErr(t("onboardingPage.archive_over_limit", { limit: megabytes(intake.upload.max_bytes), size: megabytes(file.size) }));
      if (!intake.upload.suffixes.some((s) => file.name.toLowerCase().endsWith(s)))
        return setErr(t("onboardingPage.archive_kinds", { kinds: intake.upload.suffixes.join(", ") }));
    }
    const finalName = name.trim() || suggestedName;
    if (!finalName) return setErr("Give the project a name.");
    try {
      const p: Project = await create.mutateAsync({
        name: finalName,
        source:
          type === "git" || type === "github" ? { type, url: url.trim(), ref: ref.trim() || undefined } : type === "path" ? { type, path: path.trim() } : { type },
      });
      if (type === "upload" && file) {
        setProgress(0);
        try {
          uploadAbort.current = new AbortController();
          await uploadArchive(p.id, file, setProgress, uploadAbort.current.signal);
        } catch (uploadError) {
          // A refused archive must not leave an empty project behind: the next try would
          // create a second one with the same name.
          await endpoints.deleteProject(p.id).catch(() => undefined);
          void qc.invalidateQueries({ queryKey: qk.projects });
          throw uploadError;
        }
        setProgress(null);
        void qc.invalidateQueries({ queryKey: qk.project(p.id) });
      }
      setProjectId(p.id);
      setCurrentId(p.id);
      const n = new URLSearchParams(params);
      n.set("project", p.id);
      n.set("step", "2");
      setParams(n, { replace: true });
    } catch (e) {
      setProgress(null);
      if (e instanceof DOMException && e.name === "AbortError") return void toast.success(t("onboardingPage.upload_cancelled"));
      setErr(e instanceof Error ? e.message : "The project could not be created.");
    }
  };

  const launch = async () => {
    if (!projectId) return;
    try {
      const scan = await start.mutateAsync({
        projectId,
        body: {
          privacy_level: level,
          ...reviewRequest(level, own, { provider: providerId, model: provider?.default_model ?? undefined, dryRun }),
        },
      });
      toast.success("Scan started");
      navigate(`/scans/${scan.id}`);
    } catch (e) {
      toast.error("Could not start the scan", e instanceof Error ? e.message : undefined);
    }
  };

  const canLaunch = !!projectId && (consent || level === "L0" || dryRun) && !belowFloor && (level === "L0" || !!provider?.configured);
  const launchBlocker = !projectId
    ? "Connect a repository first"
    : belowFloor
      ? `${provider?.name} needs ${provider?.min_level} or stricter`
      : level !== "L0" && !provider?.configured
        ? "Choose a provider that is configured"
        : "Tick the consent box, or turn on No-send";
  const next = () => {
    if (step === 1 && !projectId) return void connect();
    setStep(step + 1);
  };

  const langs = useMemo(() => project?.languages ?? [], [project]);
  const inventory = useOptional(`inventory-${projectId}`, () => endpoints.inventory(projectId!), !!projectId).data;
  const engines = useOptional("engines", endpoints.engines).data;

  return (
    <Content maxWidth={1180}>
      <div className="ph">
        <div>
          <div className="crumb">
            <Link to="/projects">{t("onboardingPage.projects")}</Link>
            <span>/</span>
            <span>{t("onboardingPage.new_project")}</span>
          </div>
          <h1>{t("onboardingPage.set_up_a_project")}</h1>
        </div>
        <span className="sub">Step {step} of 5</span>
      </div>
      <nav className="steps" aria-label={t("onboardingPage.setup_steps")}>
        {STEPS.map((s, i) => (
          <button
            key={s}
            type="button"
            className={`step ${i + 1 < step ? "done" : i + 1 === step ? "on" : ""}`}
            aria-current={i + 1 === step ? "step" : undefined}
            disabled={i > 0 && !projectId}
            title={i > 0 && !projectId ? "Connect a repository first" : undefined}
            onClick={() => setStep(i + 1)}
          >
            <span className="sc">{i + 1}</span>
            {s}
          </button>
        ))}
      </nav>

      {step === 1 && (
        <section className="card stack s16" style={{ padding: 24 }}>
          <div>
            <h2 style={{ fontSize: 16 }}>{t("onboardingPage.connect_a_repository")}</h2>
            <p className="sub">{t("onboardingPage.the_code_is_read_in")}</p>
          </div>
          {projectId && project ? (
            <div className="banner sm">
              Project <b>{project.name}</b> is connected. Continue to the inventory.
            </div>
          ) : intakeQ.isError ? (
            <ErrorBanner what={t("onboardingPage.sources_not_loaded")} error={intakeQ.error} onRetry={() => void intakeQ.refetch()} />
          ) : !intake ? (
            <Skeleton />
          ) : (
            <>
              <div className="g g-4" role="radiogroup" aria-label={t("onboardingPage.source")}>
                {(
                  [
                    ["path", "Local path", "A folder on the server"],
                    ["git", "Git URL", `HTTPS, from ${intake.git.hosts.join(", ")}`],
                    ["github", "GitHub", "A repository the server's token may read"],
                    ["upload", "Archive upload", `.zip or .tar.gz, up to ${megabytes(intake.upload.max_bytes)}`],
                  ] as const
                )
                  // A folder of the server stays in sight, with the reason, for those who may not use one.
                  .filter(([source]) => intake[source].available || (source === "path" && intake.path.reason === "operator_only"))
                  .map(([source, title, sub]) => (
                    <button
                      key={source}
                      type="button"
                      role="radio"
                      aria-checked={type === source}
                      disabled={!intake[source].available || progress !== null}
                      className={`lvlcard${type === source ? " on" : ""}`}
                      style={intake[source].available ? undefined : { opacity: 0.55, cursor: "not-allowed" }}
                      onClick={() => setType(source)}
                    >
                      <b>{title}</b>
                      <span className="sub">{intake[source].available ? sub : t("onboardingPage.path_operator_only")}</span>
                    </button>
                  ))}
              </div>
              {(intake.sample.available || type === "sample") && (
              <p className="sm muted">
                {type === "sample" ? (
                  <>
                    Using the bundled KavachBank sample.{" "}
                    <button type="button" className="linkbtn" onClick={() => setType(null)}>
                      Choose another source
                    </button>
                  </>
                ) : (
                  <>
                    No repository at hand?{" "}
                    <button type="button" className="linkbtn" onClick={() => setType("sample")}>
                      Use the bundled KavachBank sample
                    </button>
                  </>
                )}
              </p>
              )}
              <div className="g g-2">
                {type === "path" && (
                  <div className="fld">
                    <label htmlFor="ob-path">{t("onboardingPage.folder")}</label>
                    <input id="ob-path" className="inp mono" maxLength={4096} value={path} placeholder={t("onboardingPage.folder_example")} onChange={(e) => setPath(e.target.value)} />
                  </div>
                )}
                {type === "git" && (
                  <div className="fld">
                    <label htmlFor="ob-url">{t("onboardingPage.repository_url")}</label>
                    <input id="ob-url" className="inp mono" maxLength={2048} value={url} placeholder={t("onboardingPage.https_github_com_org_repo")} onChange={(e) => setUrl(e.target.value)} />
                  </div>
                )}
                {type === "github" && (
                  <div className="fld">
                    <label htmlFor="ob-gh">{t("onboardingPage.github_repository")}</label>
                    <input id="ob-gh" className="inp mono" maxLength={256} value={url} placeholder={t("onboardingPage.owner_name")} onChange={(e) => setUrl(e.target.value)} />
                  </div>
                )}
                {type === "sample" && (
                  <div className="fld">
                    <span className="lbl">{t("onboardingPage.bundled_sample")}</span>
                    <p className="sm muted">
                      KavachBank, a synthetic banking application with planted vulnerabilities, secrets and personal data. It ships
                      with CodeKavach; nothing is fetched.
                    </p>
                    {existingSample && (
                      <p className="sm">
                        The sample is already set up as <Link to={`/projects/${existingSample.id}`}>{existingSample.name}</Link>. Open it to
                        scan it again; continuing here adds a second copy.
                      </p>
                    )}
                  </div>
                )}
                {type === "upload" && (
                  <div className="fld">
                    <span className="lbl">{t("onboardingPage.archive")}</span>
                    <div className="dropzone">
                      <span className="sm muted">{file ? file.name : "No file chosen"}</span>
                      <button className="btn sm" type="button" disabled={progress !== null} onClick={() => fileRef.current?.click()}>
                        {file ? "Replace" : "Choose file"}
                      </button>
                      <input ref={fileRef} type="file" accept={[...intake.upload.suffixes, ".gz"].join(",")} aria-label={t("onboardingPage.archive")} hidden onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
                    </div>
                  </div>
                )}
                <div className="fld">
                  <label htmlFor="ob-name">{t("onboardingPage.project_name")}</label>
                  <input
                    id="ob-name"
                    className="inp"
                    maxLength={128}
                    value={name}
                    placeholder={suggestedName || "my-service"}
                    onChange={(e) => setName(e.target.value)}
                  />
                </div>
              </div>
              {(type === "git" || type === "github") && (
                <div className="fld">
                  <label htmlFor="ob-br">{t("onboardingPage.branch")}</label>
                  <input id="ob-br" className="inp mono" maxLength={256} value={ref} placeholder={t("onboardingPage.default_branch")} onChange={(e) => setRef(e.target.value)} />
                </div>
              )}
              {progress !== null && (
                <div className="row">
                  <div style={{ flex: 1 }}>
                    <Bar pct={progress * 100} label={t("onboardingPage.upload_progress")} />
                  </div>
                  <span className="sub mono" role="status">
                    {progress < 1 ? `${Math.floor(progress * 100)}%` : t("onboardingPage.checking_the_archive")}
                  </span>
                  <Button size="sm" onClick={() => uploadAbort.current?.abort()}>
                    {t("onboardingPage.cancel_upload")}
                  </Button>
                </div>
              )}
              {err && <ErrorBanner what={err} />}
            </>
          )}
        </section>
      )}

      {step === 2 && (
        <section className="g g-side">
          <div className="card stack">
            <div className="card-h" style={{ margin: 0 }}>
              <h2 style={{ fontSize: 16 }}>{t("onboardingPage.languages_and_inventory")}</h2>
              <span className="sub">
                {inventory?.totals?.files
                  ? `${fmtInt(inventory.totals.files)} files · ${fmtInt(inventory.totals.lines)} lines${inventory.scan_id ? "" : " · counted in place"}`
                  : project?.files
                    ? `${project.files} files`
                    : "Counted on the first scan"}
              </span>
            </div>
            <div className="tbl-wrap">
              <table className="tbl">
                <thead>
                  <tr>
                    <th>{t("onboardingPage.language")}</th>
                    <th className="num">{t("onboardingPage.files")}</th>
                    <th className="num">{t("onboardingPage.lines")}</th>
                    <th>{t("onboardingPage.share")}</th>
                    <th>{t("onboardingPage.support")}</th>
                  </tr>
                </thead>
                <tbody>
                  {(inventory?.languages ?? langs.map((l) => ({ language: l, files: 0, lines: 0, support: FULL.has(l) ? "full" : "partial" }))).map((l) => {
                    const total = inventory?.totals?.lines || 1;
                    return (
                      <tr key={l.language}>
                        <td>{languageLabel(l.language)}</td>
                        <td className="num mono">{l.files ? fmtInt(l.files) : "—"}</td>
                        <td className="num mono">{l.lines ? fmtInt(l.lines) : "—"}</td>
                        <td style={{ width: 200 }}>
                          <div className="bar">
                            <i style={{ width: `${(l.lines / total) * 100}%` }} />
                          </div>
                        </td>
                        <td>{l.support === "full" ? <span className="chip fixed">{t("onboardingPage.full")}</span> : <span className="chip">{l.support === "basic" ? "Secrets only" : "Emerging"}</span>}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
              {!inventory?.languages?.length && langs.length === 0 && (
                <div className="empty">
                  <b style={{ color: "var(--text)" }}>{t("onboardingPage.inventory_appears_after_the_first")}</b>
                  <span className="sm">
                    {["git", "github"].includes(project?.source.type ?? "") || project?.source.type === "upload"
                      ? "Archives and git repositories are unpacked and counted when the first scan ingests them."
                      : "Languages, files and lines are counted when the code is ingested."}
                  </span>
                </div>
              )}
            </div>
          </div>
          <div className="card stack">
            <h2 style={{ fontSize: 16 }}>{t("onboardingPage.engines_available")}</h2>
            {(engines ?? []).length
              ? engines!.map((e) => (
                  <label key={e.id} className="swrow" title={e.summary}>
                    <input type="checkbox" className="chk" checked={e.installed} readOnly aria-readonly="true" onClick={(ev) => ev.preventDefault()} />{" "}
                    <span>
                      {e.name}
                      {!e.installed && <span className="xs faint"> · {e.status.replace(/_/g, " ")}</span>}
                    </span>
                  </label>
                ))
              : ENGINE_GROUPS.map((g) => (
                  <label key={g} className="swrow">
                    <input type="checkbox" className="chk" checked readOnly aria-readonly="true" onClick={(e) => e.preventDefault()} /> {g}
                  </label>
                ))}
            <p className="xs faint">{t("onboardingPage.every_installed_engine_runs_on")}</p>
          </div>
        </section>
      )}

      {step === 3 && (
        <section className="stack s16">
          <div className="g" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))" }} role="radiogroup" aria-label={t("onboardingPage.privacy_level")}>
            {LEVEL_CARDS.map((c) => (
              <button key={c.l} type="button" role="radio" aria-checked={level === c.l} className={`lvlcard${level === c.l ? " on" : ""}`} onClick={() => setLevel(c.l)}>
                <span className="lvl">
                  {c.l}
                  {c.l === "L3" ? " · default" : ""}
                  <span className="meter">
                    {[0, 1, 2, 3, 4].map((i) => (
                      <i key={i} className={i < LEVEL_BARS[c.l] ? "f" : undefined} />
                    ))}
                  </span>
                </span>
                <b>{c.title}</b>
                <span className="sub">{c.sub}</span>
              </button>
            ))}
          </div>
          <div className="g g-2">
            <div className="card stack" style={{ borderColor: "var(--high)" }}>
              <div className="row">
                <Icon name="arrow-right" style={{ color: "var(--high)" }} />
                <h3>What leaves at {level}</h3>
              </div>
              <p className="sm" style={{ whiteSpace: "pre-line" }}>
                {LEAVES[level][0]}
              </p>
            </div>
            <div className="card stack" style={{ borderColor: "var(--ok)" }}>
              <div className="row">
                <Icon name="lock" className="okc" />
                <h3>{t("onboardingPage.what_stays_local")}</h3>
              </div>
              <p className="sm" style={{ whiteSpace: "pre-line" }}>
                {LEAVES[level][1]}
              </p>
            </div>
          </div>
          {level === "L1" && <div className="banner warn sm">{L1_SENDS_TERMS}</div>}
          <div className="note">
            <b>{t("onboardingPage.what_this_does_not_cover")}</b> At L2 and L3, control flow, literal shapes and public API names are still visible to the model. The
            leak check is verbatim only.
          </div>
        </section>
      )}

      {step === 4 && level === "L0" && (
        <div className="banner sm">{own ? t("scanLaunchPage.reviewed_on_your_network", { name: own.name }) : t("onboardingPage.at_l0_nothing_leaves_this")}</div>
      )}
      {step === 4 && (
        <section className="g g-3" role="radiogroup" aria-label={t("onboardingPage.provider")} style={level === "L0" ? { opacity: 0.55 } : undefined}>
          {providers.map((p) => (
            <button
              key={p.id}
              type="button"
              role="radio"
              aria-checked={providerId === p.id}
              className={`lvlcard${providerId === p.id ? " on" : ""}`}
              onClick={() => setProviderId(p.id)}
            >
              <div className="row between">
                <span className="provlogo">{p.name.replace(/[^A-Za-z]/g, "").charAt(0).toUpperCase()}</span>
                <span className={providerChip(p, settings?.default_provider) === "Default" ? "chip fixed" : "chip"}>{providerChip(p, settings?.default_provider)}</span>
              </div>
              <b>{p.name}</b>
              <span className="sub">{providerSub(p)}</span>
            </button>
          ))}
          {belowFloor && (
            <div className="banner warn sm">
              {provider?.name} needs {provider?.min_level} or stricter; go back and choose a stricter level.
            </div>
          )}
        </section>
      )}

      {step === 5 && (
        <section className="g g-side">
          <div className="card stack s16">
            <h2 style={{ fontSize: 16 }}>{t("onboardingPage.review_and_consent")}</h2>
            <dl className="dl">
              <dt>{t("onboardingPage.repository")}</dt>
              <dd className="mono">
                {project?.name ?? "—"} ·{" "}
                {project?.source.ref ??
                  (project?.source as { upload_name?: string } | undefined)?.upload_name ??
                  project?.source.url ??
                  project?.source.path ??
                  project?.source.type}
              </dd>
              <dt>{t("onboardingPage.privacy_level")}</dt>
              <dd>
                <span className="lvl">
                  {level} · {LEVEL_NAME[level]}
                </span>
              </dd>
              <dt>{t("onboardingPage.provider")}</dt>
              <dd>{level === "L0" ? (own ? own.name : "None · local engines only") : `${provider?.name ?? "—"}${provider?.local ? " · no key" : ""}`}</dd>
              <dt>{t("onboardingPage.engines")}</dt>
              <dd>{t("onboardingPage.rules_external_engines_when_installed")}</dd>
              <dt>{t("onboardingPage.policy")}</dt>
              <dd>
                {doc.path.length
                  ? `${doc.path.length} path rule${doc.path.length === 1 ? "" : "s"} · ${doc.path
                      .filter((r) => r.never_send)
                      .map((r) => r.pattern)
                      .join(", ") || "no never-send paths"}${doc.path.some((r) => r.never_send) ? " never-send" : ""}`
                  : "No path rules"}
              </dd>
            </dl>
            {level === "L0" ? (
              <div className="banner sm">{own ? t("scanLaunchPage.reviewed_on_your_network", { name: own.name }) : t("onboardingPage.at_l0_no_connection_is")}</div>
            ) : (
              <>
                <label className="swrow" style={{ alignItems: "flex-start" }}>
                  <input type="checkbox" className="chk" checked={consent} onChange={(e) => setConsent(e.target.checked)} style={{ marginTop: 3 }} /> I
                  understand that sanitised slices may be sent to the selected provider and that every payload is recorded in the egress ledger.
                </label>
                <label className="swrow">
                  <input type="checkbox" className="sw" checked={dryRun} onChange={(e) => setDryRun(e.target.checked)} /> No-send (dry run): build payloads,
                  send nothing
                </label>
              </>
            )}
            {provider && !provider.configured && level !== "L0" && <div className="banner warn sm">{provider.name} {provider.key_refs?.length ? "has no key configured" : "is not configured"}. Choose another provider.</div>}
          </div>
          <div className="note">
            <b>{t("onboardingPage.before_you_launch")}</b>
            <ul>
              <li>{t("onboardingPage.secrets_are_redacted_before_anything")}</li>
              <li>{t("onboardingPage.if_any_privacy_step_fails")}</li>
              <li>{t("onboardingPage.you_can_inspect_every_payload")}</li>
            </ul>
          </div>
        </section>
      )}

      <div className="row between">
        <Button variant="ghost" disabled={step === 1} onClick={() => setStep(step - 1)}>
          Back
        </Button>
        <div className="row">
          <Link className="btn" to={projectId ? `/projects/${projectId}` : "/projects"}>
            {projectId ? "Save and exit" : "Cancel"}
          </Link>
          {step < 5 ? (
            <Button variant="primary" onClick={next} loading={create.isPending || progress !== null}>
              Continue
            </Button>
          ) : (
            <Button
              variant="primary"
              onClick={() => void launch()}
              disabled={!canLaunch}
              loading={start.isPending}
              title={canLaunch ? undefined : launchBlocker}
            >
              Launch scan
            </Button>
          )}
        </div>
      </div>
    </Content>
  );
}
