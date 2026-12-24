import { Link } from "react-router-dom";
import { useSuppressions } from "@/api/queries";
import { ErrorBanner, SeverityBadge } from "@/components/ui";
import { findingLabel } from "@/lib/display";
import { t } from "@/i18n";

/**
 * What a change did, and every finding that a suppression or the baseline names: who, why and until
 * when, and which entries have no effect. The words come from the server, as in the reports. Absent
 * when there is nothing to say.
 */
export function ScanSuppressions({ scanId }: { scanId: string }) {
  const { data, isError, error, refetch } = useSuppressions(scanId);
  if (isError) return <ErrorBanner what={t("scanSuppressions.not_loaded")} error={error} onRetry={() => void refetch()} />;
  if (!data) return null;
  const listed = data.items.length > 0 || data.problems.length > 0 || data.summary.length > 0;
  return (
    <>
      {data.change && (
        <section className="card stack" aria-labelledby="scan-change">
          <h2 id="scan-change">{t("scanSuppressions.change")}</h2>
          <p>{data.change.summary}</p>
          <div>
            <Link className="more" to={`/findings?scan=${scanId}&view=new`}>
              {t("scanSuppressions.show_change")}
            </Link>
          </div>
        </section>
      )}
      {listed && (
        <section className="card stack" aria-labelledby="scan-suppressions">
          <h2 id="scan-suppressions">{t("scanSuppressions.title")}</h2>
          <p className="sub">{data.note}</p>
          {data.summary.map((line) => (
            <p key={line}>{line}</p>
          ))}
          {data.items.length > 0 && (
            <div className="tbl-wrap" tabIndex={0} role="region" aria-label={t("scanSuppressions.title")}>
              <table className="tbl">
                <thead>
                  <tr>
                    <th>{t("scanSuppressions.finding")}</th>
                    <th>{t("scanSuppressions.decision")}</th>
                    <th>{t("scanSuppressions.why")}</th>
                    <th>{t("scanSuppressions.who")}</th>
                    <th>{t("scanSuppressions.until")}</th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((x) => (
                    <tr key={x.finding_id}>
                      <td className="wrap">
                        <SeverityBadge severity={x.severity} /> <Link to={`/findings/${x.finding_id}`}>{x.title}</Link>
                        <div className="xs faint mono">
                          {findingLabel(x.finding_id)} · {x.location}
                        </div>
                      </td>
                      <td className="sm wrap">
                        {x.in_effect ? x.label : <b>{x.label}</b>}
                        <div className="xs faint mono">{x.place}</div>
                      </td>
                      <td className="sm wrap">
                        {x.why}
                        {x.reason && <div className="xs faint">{t("scanSuppressions.no_effect", { reason: x.reason })}</div>}
                      </td>
                      <td className="sm">{x.who}</td>
                      <td className="sm">{x.until}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {data.problems.length > 0 && (
            <ul className="sm">
              {data.problems.map((line) => (
                <li key={line}>{line}</li>
              ))}
            </ul>
          )}
        </section>
      )}
    </>
  );
}
