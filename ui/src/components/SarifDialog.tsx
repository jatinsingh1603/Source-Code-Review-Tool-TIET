import { useRef, useState } from "react";
import { Link } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { endpoints, uploadSarif } from "@/api/endpoints";
import type { Project } from "@/api/types";
import { useSession } from "@/app/session";
import { fmtDate, fmtInt } from "@/lib/display";
import { t } from "@/i18n";
import { Button, Dialog, ErrorBanner, Field, Input, Skeleton } from "@/components/ui";

/**
 * The SARIF logs of a project: results of the client's own scanners. Each scan reads them from its
 * start, so an uploaded log shows as findings after the next scan, not at once.
 */
export function SarifDialog({ project, onClose }: { project: Project; onClose: () => void }) {
  const { can } = useSession();
  const qc = useQueryClient();
  const key = ["sarif", project.id];
  const logs = useQuery({ queryKey: key, queryFn: () => endpoints.sarifImports(project.id), retry: false });
  const picker = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [tool, setTool] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [changed, setChanged] = useState(false);

  const change = async (what: string, work: () => Promise<unknown>) => {
    setBusy(what);
    setError(null);
    try {
      await work();
      setChanged(true);
      setFile(null);
      setTool("");
      await qc.invalidateQueries({ queryKey: key });
    } catch (e) {
      setError(e);
    } finally {
      setBusy(null);
    }
  };

  return (
    <Dialog
      open
      onClose={onClose}
      title={t("sarif.title", { project: project.name })}
      description={t("sarif.description")}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t("sarif.close")}
          </Button>
          <Button
            variant="primary"
            disabled={!file || busy !== null}
            loading={busy === "upload"}
            onClick={() => file && void change("upload", () => uploadSarif(project.id, file, tool.trim()))}
          >
            {t("sarif.upload")}
          </Button>
        </>
      }
    >
      <div className="stack s12">
        {error !== null && <ErrorBanner what={t("sarif.not_changed")} error={error} />}
        {changed && (
          <div className="banner sm" role="status">
            {t("sarif.applies_to_next_scan")}{" "}
            {can("scans:run") && <Link to={`/projects/${project.id}/scan`}>{t("sarif.start_a_scan")}</Link>}
          </div>
        )}
        {logs.isLoading && <Skeleton />}
        {logs.isError && <ErrorBanner what={t("sarif.not_loaded")} error={logs.error} onRetry={() => void logs.refetch()} />}
        {logs.data?.map((log) => (
          <div className="guard" key={log.tool}>
            <span className="gt">
              <b className="mono sm" style={{ color: "var(--text)" }}>
                {log.tool}
              </b>
              <br />
              <span className="xs">{t("sarif.log_line", { results: fmtInt(log.results), date: fmtDate(log.uploaded_at), user: log.uploaded_by })}</span>
            </span>
            <Button
              size="sm"
              disabled={busy !== null}
              loading={busy === log.tool}
              aria-label={t("sarif.remove_tool", { tool: log.tool })}
              onClick={() => void change(log.tool, () => endpoints.removeSarif(project.id, log.tool))}
            >
              {t("sarif.remove")}
            </Button>
          </div>
        ))}
        <div className="dropzone">
          <span className="sm muted">{file ? file.name : t("sarif.no_file_chosen")}</span>
          <Button size="sm" onClick={() => picker.current?.click()}>
            {t("sarif.choose_file")}
          </Button>
          <input
            ref={picker}
            type="file"
            hidden
            accept=".sarif,.json"
            aria-label={t("sarif.file")}
            onChange={(e) => setFile(e.target.files?.[0] ?? null)}
          />
        </div>
        <Field label={t("sarif.tool")} help={t("sarif.tool_hint")}>
          {(id, d) => <Input id={id} aria-describedby={d} className="mono" maxLength={49} value={tool} onChange={(e) => setTool(e.target.value)} />}
        </Field>
      </div>
    </Dialog>
  );
}
