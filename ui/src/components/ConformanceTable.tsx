import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { endpoints } from "@/api/endpoints";
import { useProviderChecks } from "@/api/queries";
import type { ProviderCheck, ProviderInfo } from "@/api/types";
import { useSession } from "@/app/session";
import { fmtLong } from "@/lib/display";
import { checkText, openChecks, reasonText } from "@/lib/providerReasons";
import { t } from "@/i18n";
import { Button, Empty, ErrorBanner } from "@/components/ui";

/** The last conformance run of each provider, and the button that runs one. */
export function ConformanceTable({ providers, onLedger }: { providers: ProviderInfo[]; onLedger: (check: ProviderCheck) => void }) {
  const qc = useQueryClient();
  const { can } = useSession();
  const checks = useProviderChecks();
  const [running, setRunning] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);
  const last = new Map((checks.data ?? []).filter((c) => c.kind === "conformance").map((c) => [c.provider, c]));
  const shown = providers.filter((p) => p.configured || last.has(p.id));

  const run = async (id: string) => {
    setRunning(id);
    setError(null);
    try {
      await endpoints.runConformance(id);
      await qc.invalidateQueries({ queryKey: ["provider-checks"] });
    } catch (e) {
      setError(e);
    } finally {
      setRunning(null);
    }
  };

  return (
    <section className="stack">
      <div className="row">
        <h2 style={{ fontSize: 14, fontWeight: 600 }}>{t("conformance.title")}</h2>
        <span className="xs faint">{t("conformance.sub")}</span>
      </div>
      {error !== null && <ErrorBanner what={t("conformance.not_run")} error={error} />}
      {checks.isError && <ErrorBanner what={t("conformance.not_loaded")} error={checks.error} onRetry={() => void checks.refetch()} />}
      {shown.length === 0 ? (
        <div className="card">
          <Empty title={t("conformance.none")}>{t("conformance.none_help")}</Empty>
        </div>
      ) : (
        <div className="tbl-wrap">
          <table className="tbl">
            <thead>
              <tr>
                <th>{t("conformance.provider")}</th>
                <th className="num">{t("conformance.passed")}</th>
                <th className="num">{t("conformance.failed")}</th>
                <th className="num">{t("conformance.skipped")}</th>
                <th>{t("conformance.notes")}</th>
                <th>{t("conformance.last_run")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {shown.map((p) => {
                const c = last.get(p.id);
                return (
                  <tr key={p.id}>
                    <td>
                      <b className="sm">{p.name}</b>
                      <div className="mono xs faint">{c?.model ?? p.default_model}</div>
                    </td>
                    <td className="num mono">{c?.passed ?? "—"}</td>
                    <td className={`num mono${c?.failed ? " badc" : ""}`}>{c?.failed ?? "—"}</td>
                    <td className="num mono">{c?.skipped ?? "—"}</td>
                    <td className="xs">
                      {openChecks(c?.checks).map((x) => (
                        <div key={x.id} className={x.status === "failed" ? "badc" : "faint"}>
                          {t("conformance.note", { check: checkText(x.id), reason: reasonText(x.reason) })}
                        </div>
                      ))}
                    </td>
                    <td className="sm">
                      {c ? fmtLong(c.at) : t("conformance.never")}
                      {c && can("privacy:read") && (
                        <div>
                          <button type="button" className="more linkbtn" onClick={() => onLedger(c)}>
                            {t("conformance.ledger")}
                          </button>
                        </div>
                      )}
                    </td>
                    <td>
                      {can("providers:test") && p.configured && (
                        <Button
                          size="sm"
                          aria-label={t("conformance.run_named", { name: p.name })}
                          loading={running === p.id}
                          disabled={running !== null}
                          onClick={() => void run(p.id)}
                        >
                          {t("conformance.run")}
                        </Button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
