import { Link } from "react-router-dom";
import { useDiscoveries } from "@/api/queries";
import { Empty, ErrorBanner, Skeleton } from "@/components/ui";
import { t } from "@/i18n";

/**
 * Issues the model suggested that no rule reported. They are unconfirmed: listed apart from the
 * findings, never counted with them and never part of a gate.
 */
export function ScanDiscoveries({ scanId }: { scanId: string }) {
  const { data, isLoading, isError, error, refetch } = useDiscoveries(scanId);
  // Without discovery and without a suggestion there is nothing to say.
  if (data && data.planned === null && data.items.length === 0 && !data.dropped) return null;
  return (
    <section className="card stack" aria-labelledby="scan-discoveries">
      <h2 id="scan-discoveries">{t("scanDiscoveries.title")}</h2>
      {isLoading && <Skeleton rows={2} />}
      {isError && <ErrorBanner what={t("scanDiscoveries.not_loaded")} error={error} onRetry={() => void refetch()} />}
      {data && (
        <>
          <p className="sub">{data.note}</p>
          {data.planned !== null && (
            <p className="xs faint">{t("scanDiscoveries.looked_at", { reviewed: data.reviewed ?? 0, planned: data.planned })}</p>
          )}
          {data.dropped > 0 && <p className="xs faint">{t("scanDiscoveries.dropped", { count: data.dropped })}</p>}
          {data.items.length === 0 ? (
            <Empty title={t("scanDiscoveries.none")}>{t("scanDiscoveries.none_is_no_proof")}</Empty>
          ) : (
            <div className="tbl-wrap" tabIndex={0} role="region" aria-label={t("scanDiscoveries.title")}>
              <table className="tbl">
                <thead>
                  <tr>
                    <th>{t("scanDiscoveries.issue")}</th>
                    <th>{t("scanDiscoveries.where")}</th>
                    <th>{t("scanDiscoveries.status")}</th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((d) => (
                    <tr key={`${d.path}:${d.line}:${d.cwe}:${d.title}`}>
                      <td>
                        <b>{d.title}</b> <span className="faint">CWE-{d.cwe}</span>
                        {d.reason && <div className="sm muted">{d.reason}</div>}
                      </td>
                      <td className="mono sm">
                        {d.path}:{d.line}
                        {d.finding_id && (
                          <div>
                            <Link to={`/findings/${d.finding_id}`}>{t("scanDiscoveries.beside")}</Link>
                          </div>
                        )}
                      </td>
                      <td className="sm">{d.status}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </section>
  );
}
