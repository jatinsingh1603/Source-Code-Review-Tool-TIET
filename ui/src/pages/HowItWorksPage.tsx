import { Link } from "react-router-dom";
import { t } from "@/i18n";
import { ButtonLink, Content, Icon } from "@/components/ui";

function Stand({ n, title, sub }: { n: string; title: string; sub: string }) {
  return (
    <div className="stand" style={{ flex: 1 }}>
      <span className="sn">{n}</span>
      <span className="st-t">{title}</span>
      <span className="xs muted">{sub}</span>
    </div>
  );
}

/** How it works (SCREENS.md §02): the local / boundary / remote diagram. */
export default function HowItWorksPage() {
  return (
    <Content>
      <div className="ph">
        <div>
          <div className="crumb">
            <span>{t("howItWorksPage.codekavach")}</span>
            <span>/</span>
            <span>{t("howItWorksPage.how_it_works")}</span>
          </div>
          <h1>{t("howItWorksPage.how_codekavach_works")}</h1>
          <p className="muted" style={{ marginTop: 4, maxWidth: 760 }}>
            Heavy analysis stays on your machine. Only a minimal, sanitised slice crosses the boundary, every outbound request is
            checked by the egress guard and its payload recorded in the egress ledger, and verdicts are mapped back using a vault that never leaves.
          </p>
        </div>
        <ButtonLink variant="primary" to="/start" icon={<Icon name="play" />}>
          Getting started
        </ButtonLink>
      </div>

      <section className="card" style={{ padding: 24, overflowX: "auto" }} data-scroll-x aria-label={t("howItWorksPage.where_the_code_goes")}>
        <div
          role="img"
          aria-label={t("howItWorksPage.stages_1_to_3_and")}
          style={{ display: "grid", gridTemplateColumns: "minmax(0, 1fr) 170px 230px", gap: 0, minWidth: 920 }}
        >
          <div
            style={{
              gridRow: "1 / span 3",
              border: "1px solid var(--border-strong)",
              borderRadius: "14px 0 0 14px",
              padding: 18,
              background: "var(--surface-2)",
              display: "flex",
              flexDirection: "column",
              gap: 14,
              minWidth: 520,
            }}
          >
            <div className="row between">
              <span className="sec-h">{t("howItWorksPage.your_machine_local")}</span>
              <span className="xs faint">{t("howItWorksPage.code_vault_and_ledger_never")}</span>
            </div>
            <div className="row" style={{ gap: 8, flexWrap: "nowrap" }}>
              <Stand n="01" title="Ingest & parse" sub={t("howItWorksPage.asts_symbols_call_graph")} />
              <Icon name="flow-right" className="faint" />
              <Stand n="02" title={t("howItWorksPage.deterministic_analysis")} sub={t("howItWorksPage.sast_secrets_sca_iac_taint")} />
              <Icon name="flow-right" className="faint" />
              <Stand n="03" title={t("howItWorksPage.candidate_findings")} sub={t("howItWorksPage.source_to_sink_paths_hits")} />
            </div>
            <div className="hr" />
            <div className="row" style={{ gap: 8, flexWrap: "nowrap" }}>
              <Stand n="09" title={t("howItWorksPage.issue_sync")} sub={t("howItWorksPage.github_issues_kanban")} />
              <Icon name="flow-left" className="faint" />
              <Stand n="08" title={t("howItWorksPage.audit_report")} sub={t("howItWorksPage.pdf_docx_sarif_json")} />
              <Icon name="flow-left" className="faint" />
              <Stand n="07" title={t("howItWorksPage.risk_rating")} sub={t("howItWorksPage.cwe_owasp_cvss_4_0")} />
            </div>
            <div className="row" style={{ gap: 10 }}>
              <span className="chip">
                <Icon name="lock" />
                Vault · pseudonym map
              </span>
              <span className="chip">
                <Icon name="lines" />
                Egress ledger · hash-chained
              </span>
            </div>
          </div>
          <div
            style={{
              gridRow: "1 / span 3",
              background: "var(--priv-bg)",
              borderTop: "1px solid var(--priv)",
              borderBottom: "1px solid var(--priv)",
              padding: "18px 12px",
              display: "flex",
              flexDirection: "column",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 12,
              textAlign: "center",
            }}
          >
            <span className="sec-h">{t("howItWorksPage.boundary")}</span>
            <div>
              <div className="sn mono xs" style={{ color: "var(--priv)" }}>
                04 · OUTBOUND
              </div>
              <div style={{ fontWeight: 650 }}>{t("howItWorksPage.privacy_layer")}</div>
              <div className="xs muted">{t("howItWorksPage.slice_redact_pseudonymise_leak_check")}</div>
            </div>
            <div className="xs" style={{ color: "var(--priv)", fontWeight: 600, letterSpacing: "0.06em" }}>
              THE ARMOUR
            </div>
            <div>
              <div className="sn mono xs" style={{ color: "var(--priv)" }}>
                06 · INBOUND
              </div>
              <div style={{ fontWeight: 650 }}>{t("howItWorksPage.de_pseudonymise")}</div>
              <div className="xs muted">{t("howItWorksPage.verdicts_mapped_back_from_the")}</div>
            </div>
          </div>
          <div
            style={{
              gridRow: "1 / span 3",
              border: "1px dashed var(--border-strong)",
              borderRadius: "0 8px 8px 0",
              padding: 18,
              display: "flex",
              flexDirection: "column",
              gap: 12,
              background: "var(--surface)",
            }}
          >
            <span className="sec-h" style={{ color: "var(--high-t)" }}>
              Remote · or self-hosted
            </span>
            <div className="stand">
              <span className="sn">05</span>
              <span className="st-t">{t("howItWorksPage.llm_reasoning")}</span>
              <span className="xs muted">
                Claude, OpenAI, Gemini, Grok, Bedrock, Azure, or Qwen, DeepSeek, Llama via Ollama / vLLM
              </span>
            </div>
            <div className="xs muted">{t("howItWorksPage.receives_only_the_sanitised_slice")}</div>
            <div className="note xs" style={{ background: "transparent" }}>
              At <b>L0</b> this column is empty: a local model or deterministic engines only.
            </div>
          </div>
        </div>
      </section>

      <section className="g g-3">
        <div className="card stack">
          <h2>{t("howItWorksPage.what_crosses_the_boundary")}</h2>
          <p className="sub">
            At the default L3: the minimal vulnerability-relevant slice, with secrets and PII redacted, identifiers pseudonymised, and the
            words in strings and comments replaced by filler. No whole files.
          </p>
          <Link className="btn sm" to="/privacy/inspect" style={{ alignSelf: "flex-start" }}>
            Open Privacy Inspect
          </Link>
        </div>
        <div className="card stack">
          <h2>{t("howItWorksPage.how_it_is_measured")}</h2>
          <p className="sub">
            Every payload is hashed, checked against the listed-term set and appended to a hash-chained ledger. The chain can be
            verified offline at any time.
          </p>
          <Link className="btn sm" to="/privacy/ledger" style={{ alignSelf: "flex-start" }}>
            Open Egress Ledger
          </Link>
        </div>
        <div className="note">
          <b>{t("howItWorksPage.what_this_does_not_cover")}</b>
          <ul>
            <li>{t("howItWorksPage.control_flow_literal_shapes_and")}</li>
            <li>{t("howItWorksPage.the_leak_check_is_verbatim")}</li>
            <li>{t("howItWorksPage.codekavach_measures_disclosure_it_does")}</li>
          </ul>
        </div>
      </section>
    </Content>
  );
}
