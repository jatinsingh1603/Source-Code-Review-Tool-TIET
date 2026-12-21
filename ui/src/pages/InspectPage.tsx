import { useMemo } from "react";
import { t } from "@/i18n";
import { Link, Navigate, useParams, useSearchParams } from "react-router-dom";
import { useCurrentProject } from "@/app/project-context";
import { useShell } from "@/app/shell-context";
import { useFinding, useLedger, useLedgerEntry, useOptional, usePrivacy, useScans } from "@/api/queries";
import { endpoints } from "@/api/endpoints";
import type { LedgerDetail, PrivacyLevel } from "@/api/types";
import { sortScans } from "@/lib/domain";
import { byteLength, fmtBytesText, fmtInt, fmtSeq, findingLabel, LEVEL_NAME, lineCount, payloadLineCount, scanLabel } from "@/lib/display";
import { MarkedCode, markupCounts, MarkupLegend } from "@/components/Marked";
import { Content, Empty, ErrorBanner, Hash, Segmented, Skeleton } from "@/components/ui";

const LEVELS: PrivacyLevel[] = ["L1", "L2", "L3", "L4"];

/** Privacy Inspect (SCREENS.md §10): the original beside the exact payload. */
export default function InspectPage() {
  const { scanId, seq } = useParams();
  if (!scanId || !seq) return <LatestPayload />;
  return <Inspect scanId={scanId} seq={Number(seq)} />;
}

/**
 * The nav item opens the first payload of the scan in `?scan=`, else of the project's latest
 * scan that recorded payloads (an L0 or L4 scan, or one where policy withheld everything, has
 * nothing to inspect).
 */
function LatestPayload() {
  const { current } = useCurrentProject();
  const [params] = useSearchParams();
  const linked = params.get("scan");
  const scansQ = useScans(current?.id);
  const all = sortScans(scansQ.data ?? []).filter((s) => s.status === "completed");
  const withPayloads = all.filter((s) => (s.payloads ?? 1) > 0 && s.privacy_level !== "L0");
  const scan = linked ? all.find((s) => s.id === linked) ?? { id: linked, privacy_level: undefined } : withPayloads[0];
  const latest = all[0];
  const ledger = useLedger(scan?.id);
  const entry = ledger.data?.find((e) => e.outcome === "sent" && e.finding_id) ?? ledger.data?.find((e) => e.outcome === "sent");
  if (entry && scan) return <Navigate to={`/privacy/inspect/${scan.id}/${entry.seq}`} replace />;
  const loading = !current || scansQ.isLoading || ledger.isLoading || (scan && !ledger.data);
  return (
    <Content>
      <div className="ph">
        <div>
          <div className="crumb">
            <Link to="/privacy">{t("inspectPage.privacy")}</Link>
            <span>/</span>
            <span>{t("inspectPage.inspect")}</span>
          </div>
          <h1>{t("inspectPage.privacy_inspect")}</h1>
        </div>
      </div>
      <div className="card">
        {loading ? (
          <Skeleton rows={2} />
        ) : (
          <Empty title={t("inspectPage.no_payloads_to_inspect")} action="Getting started" to="/start">
            {scan
              ? `${scanLabel(scan.id)}${scan.privacy_level ? ` (${scan.privacy_level})` : ""} recorded no payload: it ran at L0, at L4 with every candidate withheld, or policy kept every candidate local.`
              : latest
                ? "No scan of this project recorded a payload. Run a scan at L1, L2 or L3 to see what would leave this machine."
                : "Run a scan at L1, L2 or L3 to see what would leave this machine."}
          </Empty>
        )}
      </div>
    </Content>
  );
}

function Inspect({ scanId, seq }: { scanId: string; seq: number }) {
  const [params, setParams] = useSearchParams();
  const q = useLedgerEntry(scanId, seq);
  const d = q.data;
  const sentLevel = d?.entry.level;
  const level = ((params.get("level") ? `L${params.get("level")}` : sentLevel) ?? "L3") as PrivacyLevel;
  const isSent = level === sentLevel;
  // Another level's payload comes from a completed scan of this project at that level; ask only
  // when one exists, so a missing level is an empty state rather than a failed request.
  const { current } = useCurrentProject();
  const projectScans = useScans(current?.id).data ?? [];
  const hasLevel = projectScans.some((x) => x.id !== scanId && x.status === "completed" && x.privacy_level === level);
  const preview = useOptional<LedgerDetail>(`preview-${scanId}-${seq}-${level}`, () => endpoints.ledgerPreview(scanId, seq, level), !!d && !isSent && hasLevel && level !== "L4");
  const finding = useFinding(d?.entry.finding_id ?? undefined).data;
  const privacyOwn = usePrivacy(scanId).data;
  useShell({ levelPill: `${level} · ${LEVEL_NAME[level]}` });

  const shown: LedgerDetail | null | undefined = isSent ? d : preview.data;
  // The leak count belongs to the scan whose payload is shown.
  const privacyOther = usePrivacy(shown?.source_scan_id ?? undefined).data;
  const privacy = shown?.source_scan_id ? privacyOther : privacyOwn;
  const counts = shown ? markupCounts(shown.markup) : null;
  const renamed = shown?.replacements?.identifier !== undefined ? shown.replacements.identifier : shown ? new Set(shown.markup.filter((m) => m.side === "payload" && m.kind === "identifier").map((m) => shown.payload_text.slice(m.start, m.end))).size : null;
  const total = d ? d.lines_total ?? lineCount(d.original_text) : 0;
  // Lines of the original file that left, not payload lines (which add headers and stubs).
  const sent = shown ? (shown.slice_lines?.length ?? payloadLineCount(shown.payload_text)) : null;
  const shownTotal = shown?.lines_total ?? total;
  const bytes = shown ? shown.bytes ?? shown.entry?.bytes ?? byteLength(shown.payload_text) : null;
  const start = d?.original_start_line ?? d?.start_line ?? 1;
  const path = d?.path ?? finding?.locations?.[0]?.path ?? finding?.path;
  const taint = finding?.evidence?.taint_path ?? [];
  const srcLine = d?.source_line ?? taint.find((t) => t.kind === "source" && t.path === path)?.line;
  const sinkLine = d?.sink_line ?? taint.find((t) => t.kind === "sink" && t.path === path)?.line ?? (finding?.locations?.[0]?.path === path ? finding?.locations?.[0]?.start_line : undefined);
  const hl = useMemo(() => {
    const s = new Set<number>(d?.slice_lines ?? []);
    for (const r of finding?.evidence?.code?.highlight ?? []) for (let i = r.start; i <= r.end; i++) s.add(i);
    return s;
  }, [d, finding]);

  const setLevel = (l: PrivacyLevel) => {
    const n = new URLSearchParams(params);
    if (l === sentLevel) n.delete("level");
    else n.set("level", l.slice(1));
    setParams(n, { replace: true });
  };

  return (
    <Content>
      <div className="ph">
        <div>
          <div className="crumb">
            <Link to="/privacy">{t("inspectPage.privacy")}</Link>
            <span>/</span>
            <span>{t("inspectPage.inspect")}</span>
            {finding && (
              <>
                <span>/</span>
                <Link to={`/findings/${finding.id}`}>
                  {findingLabel(finding.id)} · {finding.title}
                </Link>
              </>
            )}
          </div>
          <h1>{t("inspectPage.privacy_inspect")}</h1>
          <p className="sub" style={{ marginTop: 4 }}>
            The original code on the left. The exact payload prepared for the model on the right.
          </p>
        </div>
        <div className="stack s6" style={{ alignItems: "flex-end" }}>
          <span className="xs faint">{t("inspectPage.compare_the_same_slice_at")}</span>
          <Segmented
            tabs
            label={t("inspectPage.privacy_level")}
            value={level}
            onChange={setLevel}
            options={LEVELS.map((l) => ({ value: l, label: `${l} ${LEVEL_NAME[l]}` }))}
          />
        </div>
      </div>

      {q.isError ? (
        <ErrorBanner what="This payload could not be loaded." error={q.error} onRetry={() => void q.refetch()} back={{ label: "Egress ledger", to: "/privacy/ledger" }} />
      ) : (
        <>
          <section className="card" style={{ padding: 0 }}>
            <div className="kpi-strip sm">
              <div className="kpi">
                <div className="k-l">{t("inspectPage.lines_sent")}</div>
                <div className="k-v">{sent === null ? "—" : `${level === "L4" ? 0 : Math.min(sent, shownTotal)} / ${shownTotal}`}</div>
              </div>
              <div className="kpi">
                <div className="k-l">{t("inspectPage.identifiers_renamed")}</div>
                <div className="k-v">{renamed ?? "—"}</div>
              </div>
              <div className="kpi">
                <div className="k-l">{t("inspectPage.secrets_redacted")}</div>
                <div className="k-v">{counts ? counts.redacted : "—"}</div>
              </div>
              <div className="kpi">
                <div className="k-l">{t("inspectPage.listed_terms_found")}</div>
                <div className="k-v">
                  {privacy ? fmtInt(privacy.zero_leak.occurrences) : "—"} {privacy && <small>of {fmtInt(privacy.zero_leak.checked)}</small>}
                </div>
              </div>
              <div className="kpi">
                <div className="k-l">{t("inspectPage.payload_size")}</div>
                <div className="k-v">{bytes === null ? "—" : fmtBytesText(bytes)}</div>
              </div>
              <div className="kpi">
                <div className="k-l">{t("inspectPage.sha_256")}</div>
                <div style={{ marginTop: 8 }}>{shown?.entry ? <Hash value={shown.entry.payload_hash} /> : <span className="faint">—</span>}</div>
              </div>
            </div>
          </section>

          <MarkupLegend />

          <section className="g g-2" style={{ alignItems: "start" }}>
            <div>
              {!d ? (
                <div className="card">
                  <Skeleton rows={3} />
                </div>
              ) : d.original_text ? (
                <>
                  <MarkedCode
                    text={d.original_text}
                    markup={d.markup}
                    side="original"
                    startLine={start}
                    title={
                      <>
                        <b>{t("inspectPage.original")}</b> <span className="mono muted">{path ?? ""}</span>
                      </>
                    }
                    titleRight={<span className="faint">{t("inspectPage.stays_on_this_machine")}</span>}
                    kindOf={(n) => (n === sinkLine ? "sink" : n === srcLine ? "src" : hl.has(n) ? "hl" : undefined)}
                  />
                  {(srcLine || sinkLine) && (
                    <p className="xs faint" style={{ marginTop: 8 }}>
                      Tinted lines are the vulnerability-relevant slice
                      {srcLine ? ` (source on line ${srcLine}` : " ("}
                      {sinkLine ? `${srcLine ? ", " : ""}sink on line ${sinkLine})` : ")"}
                      {isSent
                        ? "; untinted lines were not sent."
                        : `, as sent at ${sentLevel}.${shown && sent !== null ? ` The ${level} payload on the right covers ${Math.min(sent, shownTotal)} of ${shownTotal} lines of this file.` : ""}`}
                      {d.other_file_segments ? ` The slice also takes ${d.other_file_segments} segment${d.other_file_segments === 1 ? "" : "s"} from other files.` : ""}
                    </p>
                  )}
                </>
              ) : (
                <div className="card">
                  <Empty title={t("inspectPage.original_hidden")}>{t("inspectPage.reading_the_original_code_needs")}</Empty>
                </div>
              )}
            </div>

            <div>
              <div className="code-h">
                <span>
                  <b>{t("inspectPage.payload")}</b>{" "}
                  <span className="mono muted">
                    {isSent
                      ? `#${fmtSeq(seq)} · as sent`
                      : shown?.source_scan_id
                        ? `#${fmtSeq(shown.source_seq ?? shown.entry.seq)} · as sent at ${level} in ${scanLabel(shown.source_scan_id)}`
                        : `#${fmtSeq(seq)} at ${level}`}
                  </span>
                </span>
                <span style={{ color: "var(--high-t)" }}>{d?.entry.outcome?.startsWith("blocked") ? "Blocked · not sent" : shown ? "Prepared for the model" : ""}</span>
              </div>
              {!d || (!isSent && preview.isLoading) ? (
                <div className="code" style={{ padding: 16 }}>
                  <Skeleton rows={2} />
                </div>
              ) : shown ? (
                level === "L4" ? (
                  <div className="code facts">
                    {shown.payload_text.split("\n").map((l, i) => (
                      <div key={i} className={l.startsWith("//") || l.startsWith("#") ? "faint" : undefined}>
                        {l || " "}
                      </div>
                    ))}
                  </div>
                ) : (
                  <MarkedCode text={shown.payload_text} markup={shown.markup} side="payload" style={{ borderTopLeftRadius: 0, borderTopRightRadius: 0 }} />
                )
              ) : (
                <div className="code" style={{ padding: "8px 16px", whiteSpace: "normal", fontFamily: "var(--font-sans, inherit)" }}>
                  <Empty title={`No ${level} payload to compare`}>
                    {level === "L4"
                      ? "L4 sends abstract facts and one question, never code. To compare, run a scan of this project at L4; its fact payload for the same finding then appears here. Nothing is prepared or sent from this page."
                      : `This finding was prepared at ${sentLevel}. To compare, run a scan of this project at ${level}; its payload for the same finding then appears here. Nothing is prepared or sent from this page.`}
                  </Empty>
                </div>
              )}
              {level === "L1" && shown && (
                <div className="banner warn sm" style={{ marginTop: 10 }}>
                  At L1 real names, business terms and rates leave the machine. Only secrets and PII are removed.
                </div>
              )}
              {level === "L4" && shown && (
                <p className="xs faint" style={{ marginTop: 8 }}>
                  Lower precision than L3 on complex flows; see Evaluation for the measured trade-off.
                </p>
              )}
            </div>
          </section>
        </>
      )}

      <div className="note box">
        <b>{t("inspectPage.what_this_does_not_cover")}</b>
        <ul>
          <li>
            At L2 and L3 the model still sees control flow, literal shapes (a string, a number) and public API names such as{" "}
            <span className="mono">{t("inspectPage.db_query")}</span> {t("inspectPage.and")} <span className="mono">{t("inspectPage.res_json")}</span>.
          </li>
          <li>{t("inspectPage.the_leak_check_is_verbatim")}</li>
          <li>{t("inspectPage.pseudonyms_are_deterministic_per_scan")}</li>
        </ul>
      </div>
    </Content>
  );
}
