import { useState } from "react";
import { useAccessMap } from "@/api/queries";
import { Button, Empty, ErrorBanner, Skeleton } from "@/components/ui";
import { t } from "@/i18n";

const FIRST = 50;

/**
 * Every web route of the project, what stands in front of it and whether the record it names is
 * compared with the caller. The words come from the server, so the reports say the same.
 */
export function ScanAccessMap({ scanId }: { scanId: string }) {
  const { data, isLoading, isError, error, refetch } = useAccessMap(scanId);
  const [everything, setEverything] = useState<boolean | null>(null);
  const [long, setLong] = useState(false);
  if (data && !data.analysed) return null;
  const open = data?.routes.filter((r) => r.attention) ?? [];
  // Start with what needs attention, when anything does.
  const onlyOpen = everything === null ? open.length > 0 : !everything;
  const rows = onlyOpen ? open : (data?.routes ?? []);
  const shown = long ? rows : rows.slice(0, FIRST);
  return (
    <section className="card stack" aria-labelledby="scan-access-map">
      <h2 id="scan-access-map">{t("scanAccessMap.title")}</h2>
      {isLoading && <Skeleton rows={3} />}
      {isError && <ErrorBanner what={t("scanAccessMap.not_loaded")} error={error} onRetry={() => void refetch()} />}
      {data && data.routes.length === 0 && <Empty title={t("scanAccessMap.none")}>{data.note}</Empty>}
      {data && data.routes.length > 0 && (
        <>
          <p className="sub">{data.note}</p>
          <p className="sm">{data.totals.map((x) => `${x.label}: ${x.count}`).join(" · ")}</p>
          <label className="row sm">
            <input type="checkbox" checked={onlyOpen} onChange={(e) => setEverything(!e.target.checked)} />
            {t("scanAccessMap.only_attention", { count: open.length })}
          </label>
          {rows.length === 0 ? (
            <Empty title={t("scanAccessMap.nothing_open")} />
          ) : (
            <div className="tbl-wrap" tabIndex={0} role="region" aria-label={t("scanAccessMap.title")}>
              <table className="tbl">
                <thead>
                  <tr>
                    <th>{t("scanAccessMap.route")}</th>
                    <th>{t("scanAccessMap.handler")}</th>
                    <th>{t("scanAccessMap.who")}</th>
                    <th>{t("scanAccessMap.record")}</th>
                  </tr>
                </thead>
                <tbody>
                  {shown.map((r, i) => (
                    <tr key={`${r.path}:${r.line}:${r.method}:${r.route}:${i}`}>
                      <td className="mono sm">
                        {r.method} {r.route}
                        {r.changes_state && <div className="xs faint">{t("scanAccessMap.changes")}</div>}
                      </td>
                      <td className="mono sm">
                        {r.handler}
                        <div className="xs faint">
                          {r.path}:{r.line}
                        </div>
                      </td>
                      <td className="sm">
                        {r.protection === "unguarded" || r.protection === "unverified" ? <b>{r.protection_label}</b> : r.protection_label}
                        {r.guards.map((g) => (
                          <div className="xs faint" key={g}>
                            {g}
                          </div>
                        ))}
                      </td>
                      <td className="sm">{r.ownership === "missing" ? <b>{r.ownership_label}</b> : r.ownership_label}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {shown.length < rows.length && (
            <div>
              <Button size="sm" onClick={() => setLong(true)}>
                {t("scanAccessMap.show_all", { count: rows.length })}
              </Button>
            </div>
          )}
          {data.omitted > 0 && <p className="xs faint">{t("scanAccessMap.omitted", { count: data.omitted })}</p>}
        </>
      )}
    </section>
  );
}
