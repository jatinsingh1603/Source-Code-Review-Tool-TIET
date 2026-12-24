import { useMemo, useRef, useState, useSyncExternalStore } from "react";
import { t } from "@/i18n";
import { Link, useSearchParams } from "react-router-dom";
import { useCan } from "@/app/session";
import { useCurrentProject } from "@/app/project-context";
import { useFollowScanProject } from "@/app/useSelectedScan";
import { useQueryClient } from "@tanstack/react-query";
import { qk, useFindings, usePrivacy, useReports, useScan, useScans, useSettings } from "@/api/queries";
import { downloadApiFile, endpoints, fetchReport, saveBlob, type Audience } from "@/api/endpoints";
import { formatName, progressText } from "@/lib/reportProgress";
import type { Finding, Scan, Severity } from "@/api/types";
import { isFullScan, isOpen, sevCounts, sortScans } from "@/lib/domain";
import { DiffNote } from "@/components/DiffNote";
import { fmtDate, fmtInt, fmtShort, scanLabel } from "@/lib/display";
import { frameworkLabel } from "@/lib/format";
import { CWE_SHORT } from "@/lib/taxonomy";
import { Button, Content, Dialog, Empty, ErrorBanner, Hash, Icon, PageHeader, Skeleton, useToast } from "@/components/ui";

const AUDIENCES: Audience[] = ["executive", "technical", "compliance"];
const AUDIENCE: Record<Audience, { name: () => string; means: () => string }> = {
  executive: { name: () => t("reportsPage.audience_executive"), means: () => t("reportsPage.audience_executive_means") },
  technical: { name: () => t("reportsPage.audience_technical"), means: () => t("reportsPage.audience_technical_means") },
  compliance: { name: () => t("reportsPage.audience_compliance"), means: () => t("reportsPage.audience_compliance_means") },
};

/**
 * The report being generated, kept outside the page: leaving Reports while a PDF renders and
 * coming back must show that it is still running, not offer a second, parallel render.
 */
type GenerationJob = { scanId: string; progress: string };
let generation: GenerationJob | null = null;
const generationListeners = new Set<() => void>();
function setGeneration(job: GenerationJob | null) {
  generation = job;
  generationListeners.forEach((l) => l());
}
function subscribeGeneration(listener: () => void) {
  generationListeners.add(listener);
  return () => {
    generationListeners.delete(listener);
  };
}
const useGeneration = () => useSyncExternalStore(subscribeGeneration, () => generation);

/** Reports (SCREENS.md §15): generated reports, the builder and a page preview. */
export default function ReportsPage() {
  const [params, setParams] = useSearchParams();
  const { current } = useCurrentProject();
  useFollowScanProject(params.get("scan"));
  const scansQ = useScans(current?.id);
  const scans = useMemo(() => sortScans(scansQ.data ?? []).filter((s) => s.status === "completed"), [scansQ.data]);
  const latest = scans.find(isFullScan) ?? scans[0];
  const scanId = params.get("scan") ?? latest?.id;
  const scan = scans.find((s) => s.id === scanId);
  // A ?scan= that is not a completed scan here: deleted (404) or not finished. A scan of another
  // project is not stale: useFollowScanProject switches the project to it.
  const asked = useScan(params.get("scan") ?? undefined);
  const stale = !scan && !!scanId && !scansQ.isLoading && scans.length > 0 && (asked.isError || (!!asked.data && asked.data.project_id === current?.id));
  const idx = scans.findIndex((s) => s.id === scanId);
  const [baselineId, setBaselineId] = useState<string | null>(null);
  // Only an older scan can be the baseline; a choice made for another scan falls back to the previous one.
  // A delta compares two full scans.
  const older = idx >= 0 && scan?.mode !== "diff" ? scans.slice(idx + 1).filter(isFullScan) : [];
  const baseline = baselineId === "" ? undefined : older.find((s) => s.id === baselineId) ?? older[0];
  const [audience, setAudience] = useState<Audience>("technical");
  const reportsQ = useReports(scanId, audience);
  const settings = useSettings().data;
  const findings = useFindings(scanId).data;
  const baseFindings = useFindings(baseline?.id).data;
  const privacy = usePrivacy(scanId).data;
  const canSettings = useCan("settings:write");
  const toast = useToast();
  const qc = useQueryClient();
  const [chosen, setChosen] = useState<Set<string>>(new Set(["pdf", "docx", "sarif", "json"]));
  const job = useGeneration();
  const busy = job !== null;
  const progress = job ? (job.scanId === scanId ? job.progress : `${scanLabel(job.scanId)}: ${job.progress}`) : null;
  const builderRef = useRef<HTMLFormElement>(null);
  const formats = (reportsQ.data?.formats ?? []).filter((f) => f.format !== "markdown");
  const frameworks = useMemo(() => {
    const s = new Set<string>();
    for (const f of findings ?? []) {
      for (const c of f.compliance ?? []) s.add(c.framework);
      for (const fw of f.frameworks ?? []) s.add(fw);
    }
    return [...s].filter((x) => !["capec", "cwe-top25"].includes(x));
  }, [findings]);

  const select = (id: string) => {
    const n = new URLSearchParams(params);
    n.set("scan", id);
    setParams(n, { replace: true });
  };

  const generate = async () => {
    if (!scanId || generation) return;
    const forScan = scanId;
    const forAudience = audience;
    setGeneration({ scanId: forScan, progress: "Starting." });
    let ok = 0;
    // The manifest hashes the other files, so it comes last.
    const order = formats.map((f) => f.format).filter((f) => chosen.has(f)).sort((a, b) => Number(a === "manifest") - Number(b === "manifest"));
    try {
      for (const [i, fmt] of order.entries()) {
        const f = formats.find((x) => x.format === fmt);
        if (!f?.available) continue;
        const name = formatName(fmt);
        const say = (text: string) => setGeneration({ scanId: forScan, progress: `${i + 1} of ${order.length} · ${text}` });
        say(f.rendered ? `Downloading ${name}.` : `Rendering ${name}.`);
        try {
          const { blob, filename } = await fetchReport(forScan, fmt, (p) => say(progressText(p)), forAudience);
          saveBlob(blob, filename);
          ok += 1;
        } catch (e) {
          toast.error(`${name} failed`, e instanceof Error ? e.message : undefined);
        }
      }
    } finally {
      setGeneration(null);
    }
    void qc.invalidateQueries({ queryKey: qk.reports(forScan) });
    if (ok) toast.success(`Report generated · ${scanLabel(forScan)}`, `${ok} file${ok === 1 ? "" : "s"} downloaded.`);
  };

  const [deltaBusy, setDeltaBusy] = useState(false);
  const downloadDelta = async (current: string, base: string) => {
    setDeltaBusy(true);
    try {
      await downloadApiFile(`/scans/${encodeURIComponent(current)}/delta`, { baseline: base }, `codekavach-${current}.delta.html`);
      toast.success("Delta report downloaded", `${scanLabel(current)} compared with ${scanLabel(base)}.`);
    } catch (e) {
      toast.error("Delta report failed", e instanceof Error ? e.message : undefined);
    } finally {
      setDeltaBusy(false);
    }
  };

  const downloadPublicKey = async () => {
    try {
      const key = await endpoints.reportSigningKey();
      saveBlob(new Blob([key.public_key], { type: "application/x-pem-file" }), "codekavach-report-signing.pub");
      toast.success(t("reportsPage.public_key_done"), t("reportsPage.public_key_id", { id: key.key_id }));
    } catch (e) {
      toast.error(t("reportsPage.public_key_failed"), e instanceof Error ? e.message : undefined);
    }
  };

  const [preview, setPreview] = useState<string | null>(null);
  const openHtml = async () => {
    if (!scanId) return;
    try {
      const { blob } = await fetchReport(scanId, "html", undefined, audience);
      // The sandbox blocks the report's scripts anyway; dropping them keeps the console clean.
      // Without its script the report's Expand all, Theme and Print buttons do nothing, so hide them.
      const hide = "<style>#ck-expand,#ck-theme,#ck-print{display:none}</style>";
      setPreview((await blob.text()).replace(/<script\b[\s\S]*?<\/script>/gi, "").replace(/<\/head>/i, `${hide}</head>`));
    } catch (e) {
      toast.error("Preview failed", e instanceof Error ? e.message : undefined);
    }
  };

  return (
    <Content>
      <PageHeader
        crumbs={[{ label: current?.name ?? "Project", to: "/" }, { label: "Reports" }]}
        title={t("reportsPage.reports")}
        actions={
          <>
          <Button title={t("reportsPage.public_key_help")} onClick={() => void downloadPublicKey()}>
            {t("reportsPage.public_key")}
          </Button>
          <Button
            variant="primary"
            onClick={() => {
              builderRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
              builderRef.current?.querySelector<HTMLElement>("button:not(:disabled), select:not(:disabled)")?.focus({ preventScroll: true });
            }}
          >
            New report
          </Button>
          </>
        }
      />

      <div className="tbl-wrap">
        <table className="tbl">
          <thead>
            <tr>
              <th>{t("reportsPage.report")}</th>
              <th>{t("reportsPage.scan")}</th>
              <th>{t("reportsPage.audience")}</th>
              <th>{t("reportsPage.formats")}</th>
              <th>{t("reportsPage.integrity_manifest")}</th>
              <th>{t("reportsPage.generated")}</th>
              <th><span className="sr-only">{t("reportsPage.actions")}</span></th>
            </tr>
          </thead>
          <tbody>
            {scansQ.isLoading ? (
              <tr>
                <td colSpan={7}>
                  <Skeleton />
                </td>
              </tr>
            ) : (
              scans.slice(0, 8).map((s) => (
                <ReportRow key={s.id} scan={s} selected={s.id === scanId} audience={audience} title={settings?.report_title} onOpen={() => select(s.id)} />
              ))
            )}
          </tbody>
        </table>
        {!scansQ.isLoading && scans.length === 0 && (
          <Empty title={t("reportsPage.no_reports_yet")} action="Run a scan" to={current ? `/projects/${current.id}/scan` : "/projects/new"}>
            A report can be generated for any completed scan.
          </Empty>
        )}
      </div>

      {stale && scanId && (
        // A stale or mistyped ?scan= (a deleted scan, one still running) would otherwise hide the
        // builder with no word of why, and New report would do nothing.
        <div className="card">
          <Empty title={`No report for ${scanLabel(scanId)}`} action="Use the latest scan" onAction={() => latest && select(latest.id)}>
            {`${scanLabel(scanId)} is not a completed scan of ${current?.name ?? "this project"}. Choose a scan above, or use the latest one.`}
          </Empty>
        </div>
      )}

      <DiffNote scan={scan} />
      {scan && (
        <section className="g g-side-l">
          <form ref={builderRef} className="card stack s16" aria-label={t("reportsPage.report_builder")} onSubmit={(e) => e.preventDefault()}>
            <h2>{t("reportsPage.report_builder")}</h2>
            <div className="fld">
              <span className="lbl">{t("reportsPage.audience")}</span>
              <div className="seg" role="group" aria-label={t("reportsPage.audience")}>
                {AUDIENCES.map((a) => (
                  <button key={a} type="button" className={a === audience ? "on" : undefined} aria-pressed={a === audience} disabled={busy} onClick={() => setAudience(a)}>
                    {AUDIENCE[a].name()}
                  </button>
                ))}
              </div>
              <span className="xs faint">{AUDIENCE[audience].means()}</span>
            </div>
            <div className="fld">
              <label htmlFor="rb-base">{t("reportsPage.baseline_for_delta")}</label>
              <select id="rb-base" className="inp" value={baseline?.id ?? ""} onChange={(e) => setBaselineId(e.target.value)}>
                {older.map((s) => (
                  <option key={s.id} value={s.id}>
                    {scanLabel(s.id)} · {fmtDate(s.finished_at)}
                  </option>
                ))}
                <option value="">{t("reportsPage.none")}</option>
              </select>
              {baseline && scanId ? (
                <Button
                  size="sm"
                  loading={deltaBusy}
                  onClick={() => void downloadDelta(scanId, baseline.id)}
                  title={t("reportsPage.new_still_present_and_fixed")}
                >
                  Download delta report
                </Button>
              ) : (
                <span className="xs faint">{t("reportsPage.choose_an_earlier_scan_to")}</span>
              )}
            </div>
            <div className="stack s6">
              <span className="lbl">{t("reportsPage.sections")}</span>
              <ul className="stack s6 sm" style={{ margin: 0, paddingLeft: 18 }}>
                {reportsQ.data?.sections.map((s) => <li key={s}>{s}</li>)}
              </ul>
            </div>
            <div className="stack s6">
              <span className="lbl">{t("reportsPage.compliance_frameworks")}</span>
              <div className="row">
                {frameworks.length ? frameworks.map((f) => <span key={f} className="chip on">{frameworkLabel(f)}</span>) : <span className="xs faint">{t("reportsPage.mapped_from_the_findings")}</span>}
              </div>
            </div>
            <div className="fld">
              <span className="lbl">{t("reportsPage.branding")}</span>
              <span className="sm">
                {settings?.org_name || t("reportsPage.no_organisation_name")} · {settings?.classification ?? "Confidential"}
              </span>
              {canSettings && (
                <Link className="more" to="/settings#organisation">
                  {t("reportsPage.change_in_settings")}
                </Link>
              )}
            </div>
            <div className="stack s6">
              <span className="lbl">{t("reportsPage.formats")}</span>
              {reportsQ.isLoading && <Skeleton />}
              <div className="row">
                {formats.map((f) => {
                  // A format this server cannot render never shows as chosen.
                  const on = chosen.has(f.format) && f.available;
                  return (
                    <button
                      key={f.format}
                      type="button"
                      className={on ? "chip on" : "chip"}
                      style={{ cursor: f.available ? "pointer" : "not-allowed", font: "inherit", fontSize: 12 }}
                      aria-pressed={on}
                      disabled={!f.available}
                      title={f.available ? f.label : f.reason ?? "Not available"}
                      onClick={() =>
                        setChosen((c) => {
                          const n = new Set(c);
                          if (on) n.delete(f.format);
                          else n.add(f.format);
                          return n;
                        })
                      }
                    >
                      {formatName(f.format)}
                    </button>
                  );
                })}
              </div>
              {[...new Set(formats.filter((f) => !f.available && f.reason).map((f) => f.reason as string))].map((r) => (
                <p key={r} className="xs muted">
                  {formats
                    .filter((f) => !f.available && f.reason === r)
                    .map((f) => formatName(f.format))
                    .join(", ")}
                  : {r}
                </p>
              ))}
            </div>
            {reportsQ.isError &&<ErrorBanner what="Report formats could not be loaded." error={reportsQ.error} />}
            <Button variant="primary" onClick={() => void generate()} loading={busy} disabled={!chosen.size || !reportsQ.isSuccess}>
              Generate report
            </Button>
            {progress && (
              <p className="xs muted" role="status" aria-live="polite" style={{ marginTop: -8 }}>
                {progress}
              </p>
            )}
          </form>

          <div className="stack">
            <div className="row between">
              <span className="sub">Preview · {scanLabel(scan.id)} · cover and executive summary</span>
              <div className="row">
                <Button size="sm" onClick={() => void openHtml()}>
                  Open full HTML report
                  <Icon name="arrow-up-right" />
                </Button>
              </div>
            </div>
            <div className="g g-2 page-tray">
              <CoverPage
                org={settings?.org_name ?? ""}
                classification={settings?.classification ?? "Confidential"}
                title={settings?.report_title ?? "Secure Source Code Review Report"}
                project={current?.name ?? ""}
                scanId={scan.id}
                files={scan.files}
                date={scan.finished_at}
                digest={privacy?.attestation_digest}
              />
              <SummaryPage scanId={scan.id} baselineId={baseline?.id} findings={findings} base={baseFindings} privacy={privacy} />
            </div>
          </div>
        </section>
      )}
      <Dialog open={preview !== null} onClose={() => setPreview(null)} title={t("reportsPage.html_report")} size="lg" description={t("reportsPage.shown_in_a_sandbox_without")}>
        {preview !== null && (
          <iframe title={t("reportsPage.html_report_preview")} sandbox="" srcDoc={preview} style={{ width: "100%", height: "70vh", border: "1px solid var(--border)", borderRadius: 6 }} />
        )}
      </Dialog>
    </Content>
  );
}

function clip(s: string, n = 140): string {
  const t = s.replace(/[.\s]+$/, "");
  return t.length > n ? `${t.slice(0, n - 1)}…` : t;
}

function CoverPage(p: {
  org: string;
  classification: string;
  title: string;
  project: string;
  scanId: string;
  files?: number;
  date?: string | null;
  digest?: string | null;
}) {
  return (
    <div className="page" style={{ minHeight: 560, display: "flex", flexDirection: "column", justifyContent: "space-between" }}>
      <div>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
          <span style={{ fontWeight: 600, letterSpacing: "0.02em" }}>{p.org.toUpperCase()}</span>
          <span className="pm" style={{ fontSize: 10 }}>
            {p.classification.toUpperCase()}
          </span>
        </div>
        <div style={{ height: 2, background: "#101828", margin: "14px 0 64px" }} />
        <div className="pm" style={{ fontSize: 11, letterSpacing: "0.08em" }}>
          {p.title.toUpperCase()}
        </div>
        <h3 style={{ fontFamily: "'IBM Plex Serif', serif", fontSize: 26, lineHeight: 1.2, marginTop: 8 }}>
          {p.project}
          <br />
          Audit report {scanLabel(p.scanId)}
        </h3>
        <p className="pm" style={{ marginTop: 12 }}>
          Scope: {p.files ? `${fmtInt(p.files)} files` : "the project source"}. Review completed {fmtDate(p.date)}.
        </p>
      </div>
      <table>
        <tbody>
          <tr>
            <th colSpan={2}>{t("reportsPage.document_control")}</th>
          </tr>
          <tr>
            <td>{t("reportsPage.version")}</td>
            <td>1.0 · generated from scan {scanLabel(p.scanId)}</td>
          </tr>
          <tr>
            <td>{t("reportsPage.classification")}</td>
            <td>{p.classification}</td>
          </tr>
          {p.org && (
            <tr>
              <td>{t("reportsPage.prepared_by")}</td>
              <td>{p.org}</td>
            </tr>
          )}
          <tr>
            <td title={t("reportsPage.sha_256_of_the_privacy")}>{t("reportsPage.attestation_digest")}</td>
            <td style={{ fontFamily: "'IBM Plex Mono', monospace", wordBreak: "break-all" }}>{p.digest ? `sha256 ${p.digest.slice(0, 6)}…${p.digest.slice(-4)}` : "—"}</td>
          </tr>
        </tbody>
      </table>
    </div>
  );
}

function SummaryPage({
  scanId,
  baselineId,
  findings,
  base,
  privacy,
}: {
  scanId: string;
  baselineId?: string;
  findings?: Finding[];
  base?: Finding[];
  privacy?: { payloads: number; level: string; zero_leak: { occurrences: number; checked: number } } | undefined;
}) {
  if (!findings) {
    return (
      <div className="page" style={{ minHeight: 560 }}>
        <Skeleton rows={3} />
      </div>
    );
  }
  const open = findings.filter(isOpen);
  const c = sevCounts(open);
  const baseFp = new Set((base ?? []).map((f) => f.fingerprint));
  const curFp = new Set(findings.map((f) => f.fingerprint));
  const rows: [string, Severity[]][] = [
    ["Critical", ["critical"]],
    ["High", ["high"]],
    ["Medium", ["medium"]],
    ["Low and info", ["low", "info"]],
  ];
  const by = (sev: Severity[], fs: Finding[]) => fs.filter((f) => sev.includes(f.severity));
  const topics = (sev: Severity[]) =>
    [...new Set(by(sev, open).map((f) => (f.cwe && CWE_SHORT[f.cwe]) || f.cwe).filter(Boolean))].slice(0, 3).join("; ") || "—";
  return (
    <div className="page" style={{ minHeight: 560 }}>
      <div className="pm" style={{ fontSize: 10, display: "flex", justifyContent: "space-between" }}>
        <span>{scanLabel(scanId)}</span>
        <span>{t("reportsPage.executive_summary")}</span>
      </div>
      <h3 style={{ marginTop: 14 }}>{t("reportsPage.1_executive_summary")}</h3>
      <p style={{ marginTop: 8 }}>
        The review identified <b>{open.length} open findings</b>{t("reportsPage.of_which")} <b>{c.critical} are critical</b> {t("reportsPage.and")} <b>{c.high} high</b>.
        {open[0] ? ` The most serious: ${clip(open.filter((f) => f.severity === "critical")[0]?.title ?? open[0].title)}.` : ""}
      </p>
      <table style={{ marginTop: 12 }}>
        <tbody>
          <tr>
            <th>{t("reportsPage.severity")}</th>
            <th>{t("reportsPage.open")}</th>
            <th>{t("reportsPage.new")}</th>
            <th>Fixed since {baselineId ? scanLabel(baselineId) : "baseline"}</th>
          </tr>
          {rows.map(([label, sev]) => (
            <tr key={label}>
              <td>{label}</td>
              <td>{by(sev, open).length}</td>
              <td>{base ? by(sev, open).filter((f) => !baseFp.has(f.fingerprint)).length : "—"}</td>
              <td>{base ? by(sev, base).filter((f) => !curFp.has(f.fingerprint)).length : "—"}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <h3 style={{ marginTop: 18, fontSize: 14 }}>{t("reportsPage.remediation_roadmap")}</h3>
      <table style={{ marginTop: 8 }}>
        <tbody>
          <tr>
            <th>{t("reportsPage.now_7_days")}</th>
            <th>{t("reportsPage.next_30_days")}</th>
            <th>{t("reportsPage.later_90_days")}</th>
          </tr>
          <tr>
            <td>{topics(["critical"])}</td>
            <td>{topics(["high"])}</td>
            <td>{topics(["medium", "low"])}</td>
          </tr>
        </tbody>
      </table>
      {privacy && (
        <p className="pm" style={{ marginTop: 14, fontSize: 10.5 }}>
          Privacy attestation: {fmtInt(privacy.payloads)} payloads at {privacy.level}, {fmtInt(privacy.zero_leak.occurrences)} listed terms found verbatim of {fmtInt(privacy.zero_leak.checked)} checked. See the annex for what the attestation does not cover.
        </p>
      )}
    </div>
  );
}

/** One row of the reports table: the formats already rendered for that scan and its manifest. */
function ReportRow({ scan: s, selected, audience, title, onOpen }: { scan: Scan; selected: boolean; audience: Audience; title?: string; onOpen: () => void }) {
  const q = useReports(s.id, audience);
  const rendered = (q.data?.formats ?? []).filter((f) => f.rendered && f.format !== "manifest" && f.format !== "markdown");
  const manifest = (q.data?.formats ?? []).find((f) => f.format === "manifest");
  return (
    <tr className={selected ? "sel" : undefined}>
      <td>
        <b className="sm">Report · {scanLabel(s.id)}</b>
        <div className="xs faint">{title ?? "Secure code review"}</div>
      </td>
      <td className="mono sm">{scanLabel(s.id)}</td>
      <td className="sm">{AUDIENCE[audience].name()}</td>
      <td>
        {/* A minimum width keeps the tags on two or three lines on a phone, not one tag per line. */}
        <div className="row" style={{ gap: 4, minWidth: 200 }}>
          {rendered.map((f) => (
            <span key={f.format} className="tag">
              {formatName(f.format)}
            </span>
          ))}
          {q.isSuccess && rendered.length === 0 && <span className="faint sm">{t("reportsPage.none_yet")}</span>}
        </div>
      </td>
      <td>
        {manifest?.sha256 ? (
          <Hash value={manifest.sha256} copy={false} />
        ) : (
          <span className="faint sm" title={t("reportsPage.generate_the_report_with_integrity")}>
            Not generated
          </span>
        )}
      </td>
      <td className="sm muted">{fmtShort(s.finished_at)}</td>
      <td>
        <button type="button" className="more linkbtn" style={{ color: "var(--text)" }} onClick={onOpen}>
          Open <Icon name="arrow-right" />
        </button>
      </td>
    </tr>
  );
}
