import { useMemo, useState } from "react";
import { plural, t } from "@/i18n";
import { Link, useSearchParams } from "react-router-dom";
import { useCan, useRole } from "@/app/session";
import { useSelectedScan } from "@/app/useSelectedScan";
import { refusalText } from "@/lib/permissions";
import {
  useLedger,
  useLedgerEntry,
  usePrivacy,
  useProviders,
  useVerifyLedger,
} from "@/api/queries";
import { downloadApiFile } from "@/api/endpoints";
import type { LedgerEntry, LedgerVerifyResult } from "@/api/types";
import { chainStatus } from "@/lib/chain";
import { providerName } from "@/lib/domain";
import {
  byteLength,
  fmtHash,
  fmtInt,
  fmtSeq,
  fmtTime,
  findingLabel,
  scanLabel,
  zoneLabel,
} from "@/lib/display";
import { FilterMenu } from "@/components/FilterMenu";
import { MarkedCode } from "@/components/Marked";
import {
  Button,
  Content,
  Empty,
  ErrorBanner,
  Hash,
  Icon,
  IconButton,
  LevelBadge,
  MoreLink,
  Skeleton,
  SkeletonRows,
  StatusDot,
  useToast,
  type DotTone,
} from "@/components/ui";

const STATUS: Record<string, { tone: DotTone; label: string }> = {
  sent: { tone: "ok", label: "Sent" },
  completed: { tone: "ok", label: "Response" },
  // The request left but no usable answer came back (a gateway error or a timeout).
  failed: { tone: "warn", label: "No response" },
  blocked: { tone: "bad", label: "Blocked" },
  "dry-run": { tone: "neutral", label: "Dry-run" },
  recorded: { tone: "neutral", label: "Dry-run" },
  genesis: { tone: "neutral", label: "Genesis" },
};

function statusOf(e: LedgerEntry): { tone: DotTone; label: string } {
  const o = e.outcome ?? "sent";
  if (o.startsWith("blocked")) {
    const why = e.block_code ?? o.split(":")[1];
    return { tone: "bad", label: `Blocked${why ? ` · ${why.replace(/_/g, " ")}` : ""}` };
  }
  return STATUS[o] ?? { tone: "neutral", label: o };
}

function download(name: string, text: string, type: string) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

/** Egress Ledger (SCREENS.md §12): every outbound payload, hash-chained. */
/** What the ledger says is known about retention by the recipient, as a sentence. */
function retentionText(basis: NonNullable<LedgerEntry["retention_basis"]>): string {
  return {
    local: t("ledgerPage.retention_local"),
    own_server: t("ledgerPage.retention_own_server"),
    declared: t("ledgerPage.retention_declared"),
    vendor_terms: t("ledgerPage.retention_vendor_terms"),
    unverified: t("ledgerPage.retention_unverified"),
  }[basis];
}

export default function LedgerPage() {
  const [params, setParams] = useSearchParams();
  const { scanId, scans, loading: scansLoading } = useSelectedScan();
  const scan = scans.find((s) => s.id === scanId);
  const ledgerQ = useLedger(scanId);
  const privacy = usePrivacy(scanId).data;
  const providers = useProviders().data;
  const verify = useVerifyLedger();
  const toast = useToast();
  const [verified, setVerified] = useState<{ scanId: string; result: LedgerVerifyResult } | null>(null);
  // A result belongs to the scan it was asked for, not to one selected later.
  const result = verified && verified.scanId === scanId ? verified.result : null;
  const [expected, setExpected] = useState("");
  const expectHead = expected.trim().toLowerCase();
  const expectedValid = expectHead === "" || /^[0-9a-f]{64}$/.test(expectHead);
  const [q, setQ] = useState("");
  const [status, setStatus] = useState<string[]>([]);
  const [prov, setProv] = useState<string[]>([]);
  const [shown, setShown] = useState(10);
  const seq = params.get("seq") ? Number(params.get("seq")) : null;
  const detail = useLedgerEntry(scanId, seq);
  const canOriginal = useCan("privacy:read_original");
  const role = useRole();

  const entries = useMemo(
    () => [...(ledgerQ.data ?? [])].sort((a, b) => b.seq - a.seq),
    [ledgerQ.data],
  );
  const hasBytes = entries.some((e) => e.bytes !== undefined && e.bytes !== null);
  const filtered = entries.filter((e) => {
    const st = (e.outcome ?? "sent").split(":")[0]!;
    if (status.length && !status.includes(st)) return false;
    if (prov.length && !prov.includes(e.provider)) return false;
    if (q) {
      const t = q.toLowerCase().replace(/^#/, "");
      const hay =
        `${fmtSeq(e.seq)} ${e.seq} ${e.payload_hash} ${e.entry_hash} ${e.finding_id ?? ""} ${findingLabel(e.finding_id)}`.toLowerCase();
      if (!hay.includes(t)) return false;
    }
    return true;
  });
  const sent = entries.filter((e) => (e.outcome ?? "sent") === "sent").length;
  const blocked = entries.filter((e) => e.outcome?.startsWith("blocked")).length;
  // The last verification covers the payload hashes too, so its failure counts as broken.
  const chain = result
    ? result.ok === false
      ? "broken"
      : chainStatus({ chain_ok: result.ok, chain_status: result.chain_status })
    : privacy
      ? chainStatus(privacy)
      : undefined;
  const guarantee = chain !== "verified" ? null : result ? result.chain_guarantee : privacy?.chain_guarantee;
  const whyBroken = (r: LedgerVerifyResult) =>
    r.chain_reason ??
    (r.hashes_mismatched
      ? plural("ledgerPage.changed", r.hashes_mismatched)
      : r.steps?.find((s) => !s.ok && s.name !== "terms")?.summary);
  const brokenWhy = result ? whyBroken(result) : privacy?.chain_reason;
  const notOpened = (result?.payloads_missing ?? 0) + (result?.payloads_unreadable ?? 0);
  const chainTone = chain === "broken" ? "bad" : chain === "not_checked" ? "neutral" : "ok";
  const head =
    result?.head_hash ??
    privacy?.ledger_head ??
    privacy?.ledger_head_hash ??
    entries[0]?.entry_hash;
  const setSeq = (s: number | null) => {
    const n = new URLSearchParams(params);
    if (s === null) n.delete("seq");
    else n.set("seq", String(s));
    setParams(n, { replace: true });
  };

  const runVerify = () => {
    if (!scanId || !expectedValid) return;
    verify.mutate({ scanId, expectHead: expectHead || undefined }, {
      onSuccess: (r) => {
        setVerified({ scanId, result: r });
        if (r.ok === null) toast.info("Nothing to verify", "The ledger holds no entry for this scan.");
        else if (r.ok)
          toast.success(
            "Ledger chain verified",
            `${fmtInt(r.entries)} records · ${
              r.terms_found
                ? `chain and payload hash checks passed, ${plural("ledgerPage.terms_found", r.terms_found)}`
                : r.terms_checked
                  ? "chain, payload hash and zero-leak checks passed"
                  : "chain and payload hash checks passed"
            }`,
          );
        else
          toast.error(
            "Ledger chain broken",
            r.first_bad_seq ? `First bad record: ${fmtSeq(r.first_bad_seq)}` : (whyBroken(r) ?? r.message),
          );
      },
      onError: (e) => toast.error("Verification failed", e.message),
    });
  };

  const mock = scan?.provider === "mock" || scan?.send === false;
  const z = privacy?.zero_leak;

  return (
    <Content>
      <div className="ph">
        <div>
          <div className="crumb">
            <Link to="/privacy">{t("ledgerPage.privacy")}</Link>
            <span>/</span>
            <span>{t("ledgerPage.egress_ledger")}</span>
          </div>
          <h1>{t("ledgerPage.egress_ledger")}</h1>
          <p className="sub" style={{ marginTop: 4 }}>
            Every outbound payload, hash-chained in order.{" "}
            {scanId && (
              <>
                Scan <span className="mono">{scanLabel(scanId)}</span>.
              </>
            )}
          </p>
        </div>
        <div className="row">
          <Button onClick={runVerify} loading={verify.isPending} disabled={!scanId || !expectedValid}>
            Verify again
          </Button>
          <Button
            disabled={!entries.length}
            onClick={() =>
              void downloadApiFile(
                `/scans/${scanId}/ledger`,
                { format: "jsonl" },
                `codekavach-ledger-${scanId}.jsonl`,
              ).catch(() =>
                download(
                  `codekavach-ledger-${scanId}.jsonl`,
                  [...entries]
                    .reverse()
                    .map((e) => JSON.stringify(e))
                    .join("\n") + "\n",
                  "application/x-ndjson",
                ),
              )
            }
          >
            Export ledger (JSONL)
          </Button>
          <Button
            disabled={!privacy}
            onClick={() =>
              void downloadApiFile(
                `/scans/${scanId}/ledger-verification`,
                { format: "txt" },
                `codekavach-verification-${scanId}.txt`,
              ).catch(() =>
                download(
                  `codekavach-verification-${scanId}.json`,
                  JSON.stringify(
                    {
                      scan_id: scanId,
                      verified: result ?? null,
                      chain_ok: privacy?.chain_ok,
                      chain_status: chain,
                      entries: entries.length,
                      head,
                      zero_leak: privacy?.zero_leak,
                    },
                    null,
                    2,
                  ),
                  "application/json",
                ),
              )
            }
          >
            Export verification report
          </Button>
        </div>
      </div>

      {privacy && (
        <div className={`banner ${chain === "broken" ? "bad" : "info"} split`}>
          <div>
            <div className="sm" style={{ fontWeight: 600 }}>
              {chain === "broken"
                ? `Chain broken${result?.first_bad_seq ? ` at record ${fmtSeq(result.first_bad_seq)}` : brokenWhy ? `: ${brokenWhy}` : ""}`
                : chain === "not_checked"
                ? "Chain not checked: the ledger holds no entry"
                : `Chain verified · ${fmtInt(result?.entries ?? privacy.chain_entries ?? entries.length)} records · ${
                    (result?.terms_checked ?? z?.checked)
                      ? plural("ledgerPage.terms_found", result?.terms_found ?? z?.occurrences ?? 0)
                      : "no listed terms to check"
                  }`}
            </div>
            <div className="xs faint" style={{ marginTop: 2 }}>
              {result?.verified_at
                ? `Verified offline at ${fmtTime(result.verified_at)} ${zoneLabel(result.verified_at)}`
                : "Checked when the scan finished"}
              {head ? ` against head ${fmtHash(head)}` : ""}
            </div>
            {guarantee ? (
              <div className="xs faint" style={{ marginTop: 2 }}>
                {t("ledgerPage.guarantee", { guarantee })}
              </div>
            ) : null}
            {result?.expected_head && chain === "verified" ? (
              <div className="xs faint" style={{ marginTop: 2 }}>
                {t("ledgerPage.expected_found", { hash: fmtHash(result.expected_head) })}
              </div>
            ) : null}
          </div>
          <div>
            <div className="xs faint">{t("ledgerPage.chain_links")}</div>
            <StatusDot tone={chainTone} className="sm">
              {chain === "broken"
                ? "broken"
                : chain === "not_checked"
                ? "none to check"
                : `${fmtInt(result?.entries ?? entries.length)} of ${fmtInt(result?.entries ?? entries.length)} valid`}
            </StatusDot>
          </div>
          <div>
            <div className="xs faint">{t("ledgerPage.payload_hashes")}</div>
            <StatusDot tone={chainTone} className="sm">
              {fmtInt(sent)} sent
              {result?.hashes_ok !== undefined &&
                ` · ${fmtInt(result.hashes_ok + (result.hashes_mismatched ?? 0))} distinct, ${
                  result.hashes_mismatched
                    ? `${fmtInt(result.hashes_mismatched)} hash mismatch${result.hashes_mismatched === 1 ? "" : "es"}`
                    : result.hashes_ok
                      ? "every hash matches"
                      : "none checked"
                }`}{" "}
              · {fmtInt(result?.blocked ?? blocked)} blocked
            </StatusDot>
          </div>
          <div>
            <div className="xs faint">{t("ledgerPage.zero_leak_check")}</div>
            <StatusDot tone={z?.passed ? "ok" : z?.checked ? "bad" : "neutral"} className="sm">
              {result?.terms_checked !== undefined
                ? `${fmtInt(result.terms_found ?? 0)} of ${fmtInt(result.terms_checked)} terms, verbatim`
                : z?.checked
                  ? `${fmtInt(z.occurrences)} of ${fmtInt(z.checked)} terms, verbatim`
                  : "no listed terms"}
            </StatusDot>
          </div>
        </div>
      )}
      {notOpened ? (
        <div className="banner warn sm" role="status">
          {plural("ledgerPage.not_opened", notOpened)}
        </div>
      ) : null}
      {result?.payloads_orphaned ? (
        <div className="banner warn sm" role="status">
          {plural("ledgerPage.orphaned", result.payloads_orphaned)}
        </div>
      ) : null}
      {entries.length > 0 && (
        <div className="fld" style={{ maxWidth: 620 }}>
          <label htmlFor="expected-head">{t("ledgerPage.expected_label")}</label>
          <input
            id="expected-head"
            className="inp mono"
            value={expected}
            spellCheck={false}
            autoComplete="off"
            aria-describedby="expected-head-help"
            aria-invalid={!expectedValid}
            onChange={(e) => setExpected(e.target.value)}
          />
          <span id="expected-head-help" className={expectedValid ? "xs faint" : "xs badc"}>
            {expectedValid ? t("ledgerPage.expected_help") : t("ledgerPage.expected_invalid")}
          </span>
        </div>
      )}
      {mock && (
        <div className="banner warn sm">
          <span>
            <b>{scan?.provider === "mock" ? "Mock provider" : "Dry run"}:</b> the ledger shows what{" "}
            <i>{t("ledgerPage.would")}</i> have been sent. Nothing left this machine.
          </span>
        </div>
      )}

      <section
        className={seq !== null ? "g g-side" : "g"}
        style={seq !== null ? undefined : { gridTemplateColumns: "minmax(0, 1fr)" }}
      >
        <div className="stack">
          <div className="row">
            <label
              className="search"
              style={{ maxWidth: 280, background: "var(--surface)", cursor: "text" }}
            >
              <Icon name="search" />
              <input
                value={q}
                onChange={(e) => setQ(e.target.value)}
                placeholder={t("ledgerPage.hash_finding_or_sequence")}
                aria-label={t("ledgerPage.filter_by_hash_finding_or")}
                style={{
                  border: 0,
                  outline: 0,
                  background: "transparent",
                  font: "inherit",
                  color: "var(--text)",
                  flex: 1,
                  minWidth: 0,
                }}
              />
            </label>
            <FilterMenu
              all
              label={t("ledgerPage.status")}
              value={status}
              onChange={setStatus}
              options={[...new Set(entries.map((e) => (e.outcome ?? "sent").split(":")[0]!))].map(
                (s) => ({
                  value: s,
                  label: STATUS[s]?.label ?? s,
                  count: entries.filter((e) => (e.outcome ?? "sent").startsWith(s)).length,
                }),
              )}
            />
            <FilterMenu
              all
              label={t("ledgerPage.provider")}
              value={prov}
              onChange={setProv}
              options={[...new Set(entries.map((e) => e.provider))].map((p) => ({
                value: p,
                label: providerName(p, providers),
              }))}
            />
          </div>
          {ledgerQ.isError ? (
            <ErrorBanner
              what="The ledger could not be loaded."
              error={ledgerQ.error}
              onRetry={() => void ledgerQ.refetch()}
              back={{ label: "All scans", to: "/scans" }}
            />
          ) : (
            <div className="tbl-wrap">
              <table className="tbl">
                <thead>
                  <tr>
                    <th>{t("ledgerPage.seq")}</th>
                    <th>{t("ledgerPage.time")}</th>
                    <th>{t("ledgerPage.provider_model")}</th>
                    <th>{t("ledgerPage.payload_hash")}</th>
                    <th className="num">{hasBytes ? "Bytes" : "Tokens"}</th>
                    <th>{t("ledgerPage.chain_hash")}</th>
                    <th>{t("ledgerPage.status")}</th>
                  </tr>
                </thead>
                <tbody>
                  {ledgerQ.isLoading || !scanId ? (
                    scans.length || !scanId ? (
                      <SkeletonRows cols={7} />
                    ) : null
                  ) : (
                    filtered.slice(0, shown).map((e) => {
                      const st = statusOf(e);
                      return (
                        <tr
                          key={e.seq}
                          className={`click${e.seq === seq ? " sel" : ""}`}
                          tabIndex={0}
                          aria-selected={e.seq === seq}
                          onClick={() => setSeq(e.seq)}
                          onKeyDown={(k) => k.key === "Enter" && setSeq(e.seq)}
                        >
                          <td className="mono">{fmtSeq(e.seq)}</td>
                          <td className="mono sm">{fmtTime(e.timestamp)}</td>
                          <td className="sm">
                            {providerName(e.provider, providers)} · {e.model}
                          </td>
                          <td>
                            {e.outcome?.startsWith("blocked") ? (
                              <span className="faint sm">{t("ledgerPage.none")}</span>
                            ) : (
                              <Hash value={e.payload_hash} copy={false} />
                            )}
                          </td>
                          <td className="num mono">
                            {e.ref_seq != null ? (
                              <span className="faint" title={`Response to record ${fmtSeq(e.ref_seq)}; its payload size is on that row`}>
                                —
                              </span>
                            ) : (
                              fmtInt(hasBytes ? (e.bytes ?? 0) : e.tokens)
                            )}
                          </td>
                          <td>
                            <Hash value={e.entry_hash} copy={false} />
                          </td>
                          <td>
                            <StatusDot tone={st.tone}>{st.label}</StatusDot>
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
              {!ledgerQ.isLoading && scanId && entries.length === 0 && (
                <Empty title={t("ledgerPage.no_payloads_left_this_machine")}>
                  {scan?.privacy_level === "L0"
                    ? "This scan ran at L0. The ledger holds no payloads."
                    : scan?.privacy_level === "L4" && privacy?.withheld
                      ? `At L4 only abstract facts may leave. No candidate's facts could be proven closed, so all ${fmtInt(privacy.withheld)} candidates were withheld and nothing was sent.`
                      : privacy?.withheld
                        ? `Policy withheld all ${fmtInt(privacy.withheld)} candidates, so nothing was sent.`
                        : "This scan recorded no payloads."}
                </Empty>
              )}
              {!ledgerQ.isLoading && entries.length > 0 && filtered.length === 0 && (
                <Empty title={t("ledgerPage.no_records_match")}>
                  Nothing in this scan&apos;s {fmtInt(entries.length)} records matches the search or
                  filters.{" "}
                  <button
                    type="button"
                    className="linkbtn"
                    style={{ color: "var(--accent)", textDecoration: "underline" }}
                    onClick={() => {
                      setQ("");
                      setStatus([]);
                      setProv([]);
                    }}
                  >
                    Clear filters
                  </button>
                </Empty>
              )}
              {!scansLoading && !scanId && !scans.length && (
                <Empty title={t("ledgerPage.no_scans_yet")} action="Run a scan" to="/projects/new" />
              )}
            </div>
          )}
          <div className="row between sm muted">
            <span>
              Showing {Math.min(shown, filtered.length)} of {filtered.length}
            </span>
            {shown < filtered.length && (
              <Button size="sm" onClick={() => setShown((s) => s + 20)}>
                Load more
                <Icon name="arrow-down" />
              </Button>
            )}
          </div>
        </div>

        {seq !== null && (
          <div className="card stack">
            <div className="row between">
              <h2>Record {fmtSeq(seq)}</h2>
              <IconButton label={t("ledgerPage.close_record")} onClick={() => setSeq(null)}>
                <Icon name="close" />
              </IconButton>
            </div>
            {!canOriginal ? (
              <ErrorBanner
                what="This record could not be loaded."
                error={new Error(refusalText(role, "privacy:read_original"))}
              />
            ) : detail.isLoading ? (
              <Skeleton rows={2} />
            ) : detail.isError || !detail.data ? (
              <ErrorBanner what="This record could not be loaded." error={detail.error} />
            ) : (
              <>
                <dl className="dl sm">
                  <dt>{t("ledgerPage.finding")}</dt>
                  <dd>
                    {detail.data.entry.finding_id ? (
                      <Link
                        className="acc mono"
                        to={`/findings/${detail.data.entry.finding_id}`}
                        style={{ textDecoration: "none" }}
                      >
                        {findingLabel(detail.data.entry.finding_id)}
                      </Link>
                    ) : (
                      <span className="faint">—</span>
                    )}
                  </dd>
                  <dt>{t("ledgerPage.level")}</dt>
                  <dd>
                    <LevelBadge level={detail.data.entry.level} name />
                  </dd>
                  <dt>{t("ledgerPage.payload")}</dt>
                  <dd>
                    <Hash value={detail.data.entry.payload_hash} />
                  </dd>
                  <dt>{t("ledgerPage.previous")}</dt>
                  <dd>
                    <Hash value={detail.data.entry.prev_hash} />
                  </dd>
                  <dt>{t("ledgerPage.chain")}</dt>
                  <dd>
                    <Hash value={detail.data.entry.entry_hash} />
                  </dd>
                  {detail.data.entry.retention_basis && (
                    <>
                      <dt>{t("ledgerPage.retention")}</dt>
                      <dd>{retentionText(detail.data.entry.retention_basis)}</dd>
                    </>
                  )}
                  <dt>{t("ledgerPage.leak_check")}</dt>
                  <dd>
                    {z?.checked
                      ? `${fmtInt(z.occurrences)} of ${fmtInt(z.checked)} terms`
                      : "no listed terms"}
                  </dd>
                </dl>
                {detail.data.payload_text ? (
                  <div>
                    <div className="code-h">
                      <span className="sm">{t("ledgerPage.payload_read_only")}</span>
                      <span className="xs faint">
                        {fmtInt(detail.data.entry.bytes ?? byteLength(detail.data.payload_text))} B
                      </span>
                    </div>
                    <MarkedCode
                      text={detail.data.payload_text}
                      markup={detail.data.markup}
                      side="payload"
                      style={{
                        fontSize: 11.5,
                        lineHeight: "19px",
                        maxHeight: 420,
                        overflow: "auto",
                        borderTopLeftRadius: 0,
                        borderTopRightRadius: 0,
                      }}
                    />
                  </div>
                ) : (
                  <p className="sm muted">{t("ledgerPage.no_payload_body_for_this")}</p>
                )}
                {detail.data.entry.outcome === "completed" && detail.data.entry.ref_seq ? (
                  <MoreLink to={`/privacy/inspect/${scanId}/${detail.data.entry.ref_seq}`}>
                    Open request in Privacy Inspect
                  </MoreLink>
                ) : (
                  <MoreLink to={`/privacy/inspect/${scanId}/${seq}`}>
                    Open in Privacy Inspect
                  </MoreLink>
                )}
              </>
            )}
          </div>
        )}
      </section>
    </Content>
  );
}
