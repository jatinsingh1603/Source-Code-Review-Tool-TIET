import { useState } from "react";
import { useProjects, useOptional } from "@/api/queries";
import { endpoints } from "@/api/endpoints";
import type { PostureTrendPoint, Trends } from "@/api/types";
import { fmtDate, fmtInt } from "@/lib/display";
import { Card, Content, DataTable, Empty, Kpi, PageHeader, Skeleton, type Column } from "@/components/ui";

const SEVERITIES = ["critical", "high", "medium", "low"] as const;

/** The posture score of each scan as a line; the table under it holds the same numbers. */
export function PostureChart({ points }: { points: PostureTrendPoint[] }) {
  if (points.length < 2) return <p className="sm muted">Two completed scans are needed to draw a line.</p>;
  const w = 560;
  const h = 140;
  const pad = 16;
  const step = (w - pad * 2) / (points.length - 1);
  const y = (v: number) => pad + ((100 - v) / 100) * (h - pad * 2);
  const path = points.map((p, i) => `${i ? "L" : "M"}${(pad + i * step).toFixed(1)},${y(p.posture).toFixed(1)}`).join(" ");
  return (
    <svg viewBox={`0 0 ${w} ${h}`} width="100%" role="img" aria-label={`Posture score over ${points.length} scans, from ${points[0]?.posture ?? 0} to ${points[points.length - 1]?.posture ?? 0}`}>
      <line x1={pad} x2={w - pad} y1={y(100)} y2={y(100)} stroke="var(--border)" />
      <line x1={pad} x2={w - pad} y1={y(0)} y2={y(0)} stroke="var(--border)" />
      <path d={path} fill="none" stroke="var(--accent, currentColor)" strokeWidth={2} />
      {points.map((p, i) => (
        <circle key={p.scan_id} cx={pad + i * step} cy={y(p.posture)} r={3} fill="var(--accent, currentColor)">
          <title>{`${fmtDate(p.finished_at)}: ${p.posture}`}</title>
        </circle>
      ))}
    </svg>
  );
}

const COLUMNS: Column<PostureTrendPoint>[] = [
  { id: "when", header: "Finished", cell: (r) => fmtDate(r.finished_at), sortValue: (r) => r.finished_at ?? "" },
  { id: "posture", header: "Posture", cell: (r) => r.posture, sortValue: (r) => r.posture, className: "num" },
  ...SEVERITIES.map((sev) => ({
    id: sev,
    header: sev.charAt(0).toUpperCase() + sev.slice(1),
    cell: (r: PostureTrendPoint) => fmtInt(r.open[sev] ?? 0),
    sortValue: (r: PostureTrendPoint) => r.open[sev] ?? 0,
    className: "num",
  })),
  { id: "new", header: "New", cell: (r) => (r.new === null ? "—" : fmtInt(r.new)), className: "num" },
  { id: "fixed", header: "Fixed", cell: (r) => (r.fixed === null ? "—" : fmtInt(r.fixed)), className: "num" },
];

/** Trends (SCREENS.md, E33-03): posture over time, open by severity, new versus fixed, top CWEs. */
export default function TrendsPage() {
  const projects = useProjects().data ?? [];
  const [project, setProject] = useState("");
  const q = useOptional(`trends-${project || "all"}`, () => endpoints.trends(project || undefined));
  const data: Trends | null | undefined = q.data;
  const points = data?.scans ?? [];
  const latest = points[points.length - 1];
  return (
    <Content>
      <PageHeader
        crumbs={[{ label: "Organisation" }, { label: "Trends" }]}
        title="Trends"
        sub="How open findings change from scan to scan."
        actions={
          <select className="inp" aria-label="Project" value={project} onChange={(e) => setProject(e.target.value)}>
            <option value="">All projects</option>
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
        <Empty title="No completed scans yet">Trends appear once a scan has finished.</Empty>
      ) : (
        <div className="stack s16">
          <div className="kpi-strip">
            <Kpi label="Posture score" value={latest?.posture ?? "—"} unit="/ 100" detail={data?.posture_scale} />
            <Kpi label="Open findings" value={fmtInt(latest?.open_total ?? 0)} detail="in the latest scan" />
            <Kpi
              label="Mean time to remediate"
              value={data?.mttr_days === null || data?.mttr_days === undefined ? "—" : data.mttr_days.toFixed(1)}
              unit={data?.mttr_days === null ? undefined : "days"}
              detail={`${fmtInt(data?.mttr_samples ?? 0)} fixed findings`}
            />
          </div>
          <Card title="Posture over time">
            <PostureChart points={points} />
          </Card>
          <Card title="By scan">
            <DataTable bare columns={COLUMNS} rows={[...points].reverse()} rowKey={(r) => r.scan_id} caption="Open findings by severity, new and fixed, per scan" />
          </Card>
          <Card title="Top weaknesses (open)">
            {data?.top_cwes.length ? (
              <ol className="stack s4 sm">
                {data.top_cwes.map((c) => (
                  <li key={c.cwe}>
                    <span className="mono">{c.cwe}</span> · {fmtInt(c.open)} open
                  </li>
                ))}
              </ol>
            ) : (
              <p className="sm muted">No open finding names a CWE.</p>
            )}
          </Card>
        </div>
      )}
    </Content>
  );
}
