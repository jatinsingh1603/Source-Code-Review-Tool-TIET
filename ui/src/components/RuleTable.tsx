import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { endpoints } from "@/api/endpoints";
import type { Project, RuleRow } from "@/api/types";
import { fmtInt } from "@/lib/display";
import { t } from "@/i18n";
import { Button, Card, DataTable, ErrorBanner, Skeleton, type Column } from "@/components/ui";

const COUNTS = {
  findings: t("rules.findings"),
  open: t("rules.open"),
  confirmed: t("rules.confirmed"),
  false_positive: t("rules.false_positive"),
  accepted_risk: t("rules.accepted_risk"),
  fixed: t("rules.fixed"),
  proposed: t("rules.proposed"),
  active: t("rules.active"),
  expired: t("rules.expired"),
  made_milder: t("rules.made_milder"),
};

const COLUMNS: Column<RuleRow>[] = [
  { id: "rule_id", header: t("rules.rule"), cell: (r) => <span className="mono sm">{r.rule_id}</span>, sortValue: (r) => r.rule_id },
  ...(Object.keys(COUNTS) as (keyof typeof COUNTS)[]).map((name) => ({
    id: name,
    header: COUNTS[name],
    cell: (r: RuleRow) => fmtInt(r[name]),
    sortValue: (r: RuleRow) => r[name],
    className: "num",
  })),
];

/** What the findings of each rule came to in a project, and the team's decisions about it. */
export function RuleTable({ project }: { project: Project }) {
  const q = useQuery({ queryKey: ["rules", project.id], queryFn: () => endpoints.projectRules(project.id), retry: false });
  const [error, setError] = useState<unknown>(null);
  const save = async () => {
    setError(null);
    try {
      const file = await endpoints.exportDecisions(project.id);
      const url = URL.createObjectURL(new Blob([JSON.stringify(file, null, 2)], { type: "application/json" }));
      const link = document.createElement("a");
      link.href = url;
      link.download = "decisions.json";
      link.click();
      URL.revokeObjectURL(url);
    } catch (e) {
      setError(e);
    }
  };
  return (
    <Card title={t("rules.title")}>
      <div className="stack s12">
        <p className="sm muted">{t("rules.description")}</p>
        {error !== null && <ErrorBanner what={t("rules.not_exported")} error={error} />}
        {q.isLoading && <Skeleton />}
        {q.isError && <ErrorBanner what={t("rules.not_loaded")} error={q.error} onRetry={() => void q.refetch()} />}
        {q.data &&
          (q.data.rules.length ? (
            <DataTable columns={COLUMNS} rows={q.data.rules} rowKey={(r) => r.rule_id} />
          ) : (
            <p className="sm muted">{t("rules.none")}</p>
          ))}
        <div className="row">
          <Button size="sm" onClick={() => void save()}>
            {t("rules.export")}
          </Button>
        </div>
      </div>
    </Card>
  );
}
