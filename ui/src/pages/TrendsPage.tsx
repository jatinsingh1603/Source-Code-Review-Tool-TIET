import { useState } from "react";
import { useProjects, useOptional } from "@/api/queries";
import { endpoints } from "@/api/endpoints";
import type { PostureTrendPoint, Trends } from "@/api/types";
import { fmtInt } from "@/lib/display";
import { formatDate, plural, t } from "@/i18n";
import { RuleTable } from "@/components/RuleTable";
import { Card, Content, DataTable, Empty, Kpi, PageHeader, Skeleton, type Column } from "@/components/ui";

const SEVERITIES = ["critical", "high", "medium", "low"] as const;

/** The posture score of each scan as a line; the table under it holds the same numbers. */
export function PostureChart({ points }: { points: PostureTrendPoint[] }) {
  if (points.length < 2) return <p className="sm muted">{t("trends.chart.needTwo")}</p>;
  const w = 560;
  const h = 140;
  const pad = 16;
  const step = (w - pad * 2) / (points.length - 1);
  const y = (v: number) => pad + ((100 - v) / 100) * (h - pad * 2);
  const path = points.map((p, i) => `${i ? "L" : "M"}${(pad + i * step).toFixed(1)},${y(p.posture).toFixed(1)}`).join(" ");
  return (
    <svg viewBox={`0 0 ${w} ${h}`} width="100%" role="img" aria-label={t("trends.chart.label", { count: points.length, first: points[0]?.posture ?? 0, last: points[points.length - 1]?.posture ?? 0 })}>
      <line x1={pad} x2={w - pad} y1={y(100)} y2={y(100)} stroke="var(--border)" />
      <line x1={pad} x2={w - pad} y1={y(0)} y2={y(0)} stroke="var(--border)" />
      <path d={path} fill="none" stroke="var(--accent, currentColor)" strokeWidth={2} />
      {points.map((p, i) => (
        <circle key={p.scan_id} cx={pad + i * step} cy={y(p.posture)} r={3} fill="var(--accent, currentColor)">
          <title>{`${formatDate(p.finished_at)}: ${p.posture}`}</title>
        </circle>
      ))}
    </svg>
  );
}

const COLUMNS: Column<PostureTrendPoint>[] = [
  { id: "when", header: t("trends.table.finished"), cell: (r) => formatDate(r.finished_at), sortValue: (r) => r.finished_at ?? "" },
  { id: "posture", header: t("trends.table.posture"), cell: (r) => r.posture, sortValue: (r) => r.posture, className: "num" },
  ...SEVERITIES.map((sev) => ({
    id: sev,
    header: t(`severity.${sev}`),
    cell: (r: PostureTrendPoint) => fmtInt(r.open[sev] ?? 0),
    sortValue: (r: PostureTrendPoint) => r.open[sev] ?? 0,
    className: "num",
  })),
  { id: "new", header: t("trends.table.new"), cell: (r) => (r.new === null ? "—" : fmtInt(r.new)), className: "num" },
  { id: "fixed", header: t("trends.table.fixed"), cell: (r) => (r.fixed === null ? "—" : fmtInt(r.fixed)), className: "num" },
];

/** Trends (SCREENS.md, E33-03): posture over time, open by severity, new versus fixed, top CWEs. */
export default function TrendsPage() {
  const projects = useProjects().data ?? [];
  const [project, setProject] = useState("");
  const picked = projects.find((p) => p.id === project);
  const q = useOptional(`trends-${project || "all"}`, () => endpoints.trends(project || undefined));
  const data: Trends | null | undefined = q.data;
  const points = data?.scans ?? [];
  const latest = points[points.length - 1];
  return (
    <Content>
      <PageHeader
        crumbs={[{ label: "Organisation" }, { label: t("trends.crumb") }]}
        title={t("trends.title")}
        sub={t("trends.sub")}
        actions={
          <select className="inp" aria-label={t("trends.project")} value={project} onChange={(e) => setProject(e.target.value)}>
            <option value="">{t("trends.allProjects")}</option>
            {projects.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>
        }
      />
      {q.isLoading ? (
        <Skeleton />
      ) : !points.length ? (
        <Empty title={t("trends.empty.title")}>{t("trends.empty.body")}</Empty>
      ) : (
        <div className="stack s16">
          <div className="kpi-strip">
            <Kpi label={t("trends.kpi.posture")} value={latest?.posture ?? "—"} unit="/ 100" detail={data?.posture_scale} />
            <Kpi label={t("trends.kpi.open")} value={fmtInt(latest?.open_total ?? 0)} detail={t("trends.kpi.openDetail")} />
            <Kpi
              label={t("trends.kpi.mttr")}
              value={data?.mttr_days === null || data?.mttr_days === undefined ? "—" : data.mttr_days.toFixed(1)}
              unit={data?.mttr_days === null ? undefined : t("trends.kpi.days")}
              detail={plural("trends.kpi.fixedCount", data?.mttr_samples ?? 0)}
            />
          </div>
          <Card title={t("trends.chart.title")}>
            <PostureChart points={points} />
          </Card>
          <Card title={t("trends.table.title")}>
            <DataTable bare columns={COLUMNS} rows={[...points].reverse()} rowKey={(r) => r.scan_id} caption={t("trends.table.caption")} />
          </Card>
          <Card title={t("trends.cwes.title")}>
            {data?.top_cwes.length ? (
              <ol className="stack s4 sm">
                {data.top_cwes.map((c) => (
                  <li key={c.cwe}>
                    {plural("trends.cwes.row", c.open, { cwe: c.cwe })}
                  </li>
                ))}
              </ol>
            ) : (
              <p className="sm muted">{t("trends.cwes.none")}</p>
            )}
          </Card>
        </div>
      )}
      {picked && <RuleTable key={picked.id} project={picked} />}
    </Content>
  );
}
