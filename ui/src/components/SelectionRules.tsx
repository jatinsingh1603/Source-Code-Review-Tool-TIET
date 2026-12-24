import { useProviderSelection } from "@/api/queries";
import { reasonText } from "@/lib/providerReasons";
import { t } from "@/i18n";
import { ErrorBanner, Skeleton } from "@/components/ui";

/** Which provider a scan uses, as the server works it out from its configuration now. */
export function SelectionRules() {
  const q = useProviderSelection();
  const s = q.data;
  return (
    <div className="card">
      <div className="card-h">
        <div>
          <h2>{t("selectionRules.title")}</h2>
          <p className="sub">{t("selectionRules.sub")}</p>
        </div>
      </div>
      {q.isLoading && <Skeleton rows={3} />}
      {q.isError && <ErrorBanner what={t("selectionRules.not_loaded")} error={q.error} onRetry={() => void q.refetch()} />}
      {s && (
        <div className="tbl-wrap" style={{ border: 0 }}>
          <table className="tbl">
            <thead>
              <tr>
                <th>{t("selectionRules.when")}</th>
                <th>{t("selectionRules.use")}</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td className="sm">{t("selectionRules.level_l0")}</td>
                <td className="sm">{t("selectionRules.no_model")}</td>
              </tr>
              <tr>
                <td className="sm">{t("selectionRules.names_one")}</td>
                <td className="sm">{t("selectionRules.that_one")}</td>
              </tr>
              <tr>
                <td className="sm">{t("selectionRules.names_none")}</td>
                <td className="sm">
                  {s.default.provider === "auto" ? t("selectionRules.as_automatic") : s.default.name}
                  {s.default.provider !== "auto" && s.default.reason && <span className="xs badc"> · {reasonText(s.default.reason)}</span>}
                </td>
              </tr>
              <tr>
                <td className="sm">{t("selectionRules.automatic")}</td>
                <td className="sm">
                  <b>{s.auto.name}</b>
                  {s.auto.fallback && <span className="xs faint"> · {reasonText(s.auto.fallback)}</span>}
                  {s.auto.tried.length > 0 && (
                    <ol className="xs" aria-label={t("selectionRules.order")}>
                      {s.auto.tried.map((p) => (
                        <li key={p.provider}>
                          {p.name}
                          <span className="faint">
                            {" · "}
                            {p.state === "chosen" ? t("selectionRules.used") : p.state === "skipped" ? reasonText(p.reason) : t("selectionRules.next")}
                          </span>
                        </li>
                      ))}
                    </ol>
                  )}
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      )}
      <p className="xs faint" style={{ marginTop: 12 }}>
        {t("selectionRules.floor_note")}
      </p>
    </div>
  );
}
