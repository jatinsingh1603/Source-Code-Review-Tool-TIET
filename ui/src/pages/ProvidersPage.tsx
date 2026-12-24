import { useMemo, useState } from "react";
import { t } from "@/i18n";
import {
  useOptional,
  useProviderChecks,
  useProviderDefinitions,
  useProviders,
  useScans,
  useSettings,
  useTestProvider,
} from "@/api/queries";
import { endpoints } from "@/api/endpoints";
import type { ProviderCheck, ProviderDefinition, ProviderInfo, ProviderTestResult } from "@/api/types";
import { useSession } from "@/app/session";
import { fmtInt, fmtLong } from "@/lib/display";
import { CheckLedgerDialog } from "@/components/CheckLedgerDialog";
import { ConformanceTable } from "@/components/ConformanceTable";
import { ProviderDialog } from "@/components/ProviderDialog";
import { SelectionRules } from "@/components/SelectionRules";
import { Button, Content, Empty, ErrorBanner, PageHeader, Skeleton, StatusDot, useToast } from "@/components/ui";

const CAP_LABEL: Record<string, string> = {
  structured_output: "Structured output",
  tool_calling: "Tool use",
  batch: "Batch",
  local: "Local",
};

function logo(name: string): string {
  const w = name.replace(/[^A-Za-z ]/g, " ").trim().split(/\s+/);
  return (w[0]?.[0] ?? "?").toUpperCase();
}

function caps(p: ProviderInfo): string[] {
  const c = p.capabilities;
  if (!c) return [];
  if (Array.isArray(c)) return c.map((x) => CAP_LABEL[x] ?? x);
  return Object.entries(c)
    .filter(([k, v]) => v === true && CAP_LABEL[k])
    .map(([k]) => CAP_LABEL[k]!);
}

/** What the provider costs: nothing, your hardware, your rate card, or not known yet. */
function cost(p: ProviderInfo): string {
  if (p.kind === "mock" || p.kind === "replay") return t("providersPage.cost_none");
  if (p.prices) {
    return t("providersPage.rate_card", { input: p.prices.input_per_mtok, output: p.prices.output_per_mtok });
  }
  return p.local ? t("providersPage.cost_your_hardware") : t("providersPage.no_rate_card");
}

/** Providers (SCREENS.md §14): configured LLM providers, health and usage. */
export default function ProvidersPage() {
  const q = useProviders();
  const settings = useSettings().data;
  const scans = useScans().data;
  const test = useTestProvider();
  const toast = useToast();
  const { can } = useSession();
  const operator = can("settings:write");
  const checks = useProviderChecks().data;
  const definitions = useProviderDefinitions(operator).data;
  // Without a card of their own these could not be changed or deleted.
  const unused = (definitions ?? []).filter((d) => !d.in_use);
  const [editing, setEditing] = useState<ProviderDefinition | "new" | null>(null);
  const [ledgerOf, setLedgerOf] = useState<ProviderCheck | null>(null);
  const lastHealth = useMemo(
    () => new Map((checks ?? []).filter((c) => c.kind === "health").map((c) => [c.provider, c])),
    [checks],
  );
  const [health, setHealth] = useState<Record<string, ProviderTestResult | "running">>({});

  const runAll = async () => {
    for (const p of q.data ?? []) {
      if (!p.configured) continue;
      setHealth((h) => ({ ...h, [p.id]: "running" }));
      try {
        const r = await test.mutateAsync({ id: p.id });
        setHealth((h) => ({ ...h, [p.id]: r }));
      } catch (e) {
        setHealth((h) => ({ ...h, [p.id]: { ok: false, latency_ms: 0, model: "", message: e instanceof Error ? e.message : "failed" } }));
      }
    }
    toast.info("Health checks finished");
  };

  const month = new Date().toISOString().slice(0, 7);
  const month0 = month;
  const usageQ = useOptional(`usage-${month0}`, () => endpoints.providerUsage(month0), can("privacy:read"));
  const usage = useMemo(() => {
    const m = new Map<string, number>();
    for (const s of scans ?? []) {
      if ((s.created_at ?? s.started_at ?? "").slice(0, 7) !== month) continue;
      const t = s.privacy_summary?.tokens_sent ?? 0;
      if (t) m.set(s.provider, (m.get(s.provider) ?? 0) + t);
    }
    return [...m.entries()].sort((a, b) => b[1] - a[1]);
  }, [scans, month]);
  const maxUse = usage[0]?.[1] ?? 1;
  const monthName = new Date().toLocaleString("en-GB", { month: "long" });

  return (
    <Content>
      <PageHeader
        crumbs={[{ label: "Organisation" }, { label: "Providers" }]}
        title={t("providersPage.providers")}
        sub={t("providersPage.bring_your_own_keys_keys")}
        actions={
          <>
            <Button
              onClick={() => void runAll()}
              loading={test.isPending}
              disabled={!can("providers:test")}
              title={can("providers:test") ? "Sends a short test request to each configured provider" : "Testing providers needs the Developer role or higher."}
            >
              Run health checks
            </Button>
            {operator && (
              <Button variant="primary" onClick={() => setEditing("new")}>
                {t("providersPage.add_provider")}
              </Button>
            )}
          </>
        }
      />
      {q.isError && <ErrorBanner what="Providers could not be loaded." error={q.error} onRetry={() => void q.refetch()} />}
      <section className="g g-3">
        {q.isLoading
          ? [0, 1, 2].map((i) => (
              <div key={i} className="card">
                <Skeleton rows={2} />
              </div>
            ))
          : (q.data ?? []).map((p) => {
              const stored = lastHealth.get(p.id);
              const h: ProviderTestResult | "running" | undefined =
                health[p.id] ??
                (stored && {
                  ok: stored.ok,
                  latency_ms: stored.latency_ms ?? 0,
                  model: stored.model ?? "",
                  message: stored.message ?? "",
                  hint: stored.hint,
                });
              const definition = definitions?.find((d) => d.id === p.id && d.in_use);
              const st =
                h === "running"
                  ? { tone: "acc" as const, label: "Checking" }
                  : h
                    ? h.ok
                      ? { tone: "ok" as const, label: `Healthy · ${h.latency_ms} ms` }
                      : { tone: "warn" as const, label: "Unreachable" }
                    : p.enabled === false
                      ? { tone: "neutral" as const, label: t("providersPage.switched_off") }
                      : !p.configured
                        ? { tone: "bad" as const, label: p.sealed_key === "error" ? "Key unreadable" : p.key_refs?.length ? "Key missing" : "Not configured" }
                        : { tone: "neutral" as const, label: "Not checked" };
              return (
                <div key={p.id} className="card stack">
                  <div className="row between">
                    <div className="row" style={{ gap: 10 }}>
                      <span className="provlogo">{logo(p.name)}</span>
                      <div>
                        <b>{p.name}</b>
                        <div className="xs faint mono">wire: {p.wire ?? p.kind}</div>
                      </div>
                    </div>
                    <span title={h && h !== "running" ? h.message : undefined}>
                      <StatusDot tone={st.tone} className="sm">
                        {st.label}
                      </StatusDot>
                    </span>
                  </div>
                  <div className="row">
                    {caps(p).map((c) => (
                      <span key={c} className="chip">
                        {c}
                      </span>
                    ))}
                    {p.terms?.aggregator && <span className="chip">{t("providersPage.intermediary")}</span>}
                    {p.terms?.verified === false && <span className="chip">{t("providersPage.terms_not_verified")}</span>}
                    {settings?.default_provider === p.id && <span className="chip fixed">{t("providersPage.default")}</span>}
                  </div>
                  {p.hint && <p className="sub">To use this provider, {p.hint}.</p>}
                  {!p.hint && h && h !== "running" && !h.ok && h.hint && (
                    <p className="sub">{t("providersPage.check_failed", { hint: h.hint })}</p>
                  )}
                  <dl className="dl sm">
                    <dt>{t("providersPage.key")}</dt>
                    <dd>
                      {p.sealed_key
                        ? p.sealed_key === "set"
                          ? t("providersPage.saved_for_this_organisation")
                          : t("providersPage.the_saved_key_does_not")
                        : p.key_ref_status?.length
                        ? p.key_ref_status.map((k) => (
                            <div key={k.ref}>
                              <span className="mono xs">{k.ref}</span> · {k.present ? "present" : k.state === "not-set" ? "missing" : k.state}
                            </div>
                          ))
                        : p.key_refs?.length
                        ? p.key_refs.map((r) => (
                            <span key={r}>
                              <span className="mono xs">{r}</span> · {p.configured ? "present" : "missing"}
                            </span>
                          ))
                        : p.local
                          ? "Offline · no key"
                          : "None needed"}
                    </dd>
                    {p.models.length > 0 && (
                      <>
                        <dt>{t("providersPage.models")}</dt>
                        <dd className="mono xs">{p.models.join(" · ")}</dd>
                      </>
                    )}
                    {(p.endpoint || p.host) && (
                      <>
                        <dt>{t("providersPage.endpoint")}</dt>
                        <dd className="mono xs" style={{ wordBreak: "break-all" }}>
                          {p.endpoint ?? p.host}
                        </dd>
                      </>
                    )}
                    <dt>{t("providersPage.trust_tier")}</dt>
                    <dd>
                      {p.trust_tier ?? (p.local ? "local" : "remote")}
                      {p.min_level ? ` · needs ${p.min_level} or stricter` : ""}
                    </dd>
                    {p.retention_note && (
                      <>
                        <dt>{t("providersPage.data_use")}</dt>
                        <dd className="xs">{p.retention_note}</dd>
                      </>
                    )}
                    <dt>{t("providersPage.cost")}</dt>
                    <dd className={p.local || p.prices ? undefined : "faint"}>{cost(p)}</dd>
                    {stored && (
                      <>
                        <dt>{t("providersPage.last_check")}</dt>
                        <dd>
                          {t("providersPage.checked_by", { time: fmtLong(stored.at), user: stored.by })}{" "}
                          {can("privacy:read") && (
                            <button type="button" className="more linkbtn" onClick={() => setLedgerOf(stored)}>
                              {t("providersPage.ledger_entry")}
                            </button>
                          )}
                        </dd>
                      </>
                    )}
                  </dl>
                  {definition && (
                    <div className="row">
                      <Button size="sm" aria-label={t("providersPage.edit_named", { name: p.name })} onClick={() => setEditing(definition)}>
                        {t("providersPage.edit")}
                      </Button>
                    </div>
                  )}
                </div>
              );
            })}
      </section>
      {unused.length > 0 && (
        <section className="card stack" aria-label={t("providersPage.unused_title")}>
          <div>
            <h2>{t("providersPage.unused_title")}</h2>
            <p className="sub">{t("providersPage.unused_help")}</p>
          </div>
          {unused.map((d) => (
            <div key={d.id} className="row between">
              <span className="mono sm">{d.id}</span>
              <Button size="sm" aria-label={t("providersPage.edit_named", { name: d.id })} onClick={() => setEditing(d)}>
                {t("providersPage.edit")}
              </Button>
            </div>
          ))}
        </section>
      )}

      <section className="g g-2">
        <SelectionRules />
        <div className="card">
          <div className="card-h">
            <div>
              <h2>Token usage, {monthName}</h2>
              <p className="sub">{t("providersPage.input_and_output_tokens_recorded")}</p>
            </div>
          </div>
          {usageQ.data?.usage.length ? (
            <div className="stack" style={{ gap: 12 }}>
              <div className="legend">
                <span>
                  <i style={{ background: "var(--text)" }} />
                  Input
                </span>
                <span>
                  <i style={{ background: "var(--accent)" }} />
                  Output
                </span>
              </div>
              {(() => {
                const max = Math.max(1, ...usageQ.data.usage.map((u) => u.input_tokens + u.output_tokens));
                return usageQ.data.usage.map((u) => (
                  <div key={u.provider}>
                    <div className="row between sm">
                      <span>
                        {q.data?.find((p) => p.id === u.provider)?.name ?? u.provider}
                        <span className="xs faint"> · {fmtInt(u.requests)} requests</span>
                      </span>
                      <span className="mono">
                        {fmtInt(u.input_tokens)} · {fmtInt(u.output_tokens)}
                        {u.cost_usd !== null && u.cost_usd !== undefined && (
                          <span className="faint"> · {t("providersPage.usd", { amount: u.cost_usd.toFixed(2) })}</span>
                        )}
                      </span>
                    </div>
                    <div className="tokbar">
                      <i style={{ width: `${(u.input_tokens / max) * 100}%` }} />
                      <i className="out" style={{ width: `${(u.output_tokens / max) * 100}%` }} />
                    </div>
                  </div>
                ));
              })()}
            </div>
          ) : usage.length === 0 ? (
            <Empty title={t("providersPage.no_usage_this_month")}>{t("providersPage.payloads_sent_this_month_appear")}</Empty>
          ) : (
            <div className="stack" style={{ gap: 12 }}>
              {usage.map(([id, n]) => (
                <div key={id}>
                  <div className="row between sm">
                    <span>{q.data?.find((p) => p.id === id)?.name ?? id}</span>
                    <span className="mono">{fmtInt(n)}</span>
                  </div>
                  <div className="tokbar">
                    <i style={{ width: `${(n / maxUse) * 100}%` }} />
                  </div>
                </div>
              ))}
            </div>
          )}
          <p className="xs faint" style={{ marginTop: 12 }}>
            {t("providersPage.where_costs_come_from")}
          </p>
        </div>
      </section>

      <ConformanceTable providers={q.data ?? []} onLedger={setLedgerOf} />
      {editing && <ProviderDialog definition={editing === "new" ? null : editing} onClose={() => setEditing(null)} />}
      {ledgerOf && (
        <CheckLedgerDialog
          check={ledgerOf}
          name={q.data?.find((p) => p.id === ledgerOf.provider)?.name ?? ledgerOf.provider}
          onClose={() => setLedgerOf(null)}
        />
      )}
    </Content>
  );
}
