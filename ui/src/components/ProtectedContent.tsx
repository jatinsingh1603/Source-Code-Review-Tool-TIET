import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { endpoints } from "@/api/endpoints";
import type { Project, ProtectedMatch } from "@/api/types";
import { useSession } from "@/app/session";
import { fmtDate, fmtInt } from "@/lib/display";
import { t } from "@/i18n";
import { Button, ErrorBanner, Field, Input, Skeleton } from "@/components/ui";

function why(m: ProtectedMatch): string {
  if (m.reason === "copy") return t("protected.match_copy", { function: m.function || m.path, line: m.line, pct: m.same_pct, label: m.label });
  return m.reason === "registered" ? t("protected.match_registered", { label: m.label }) : t("protected.match_not_compared");
}

/** The code and values of a project that never leave, wherever they are found. */
export function ProtectedContent({ project }: { project: Project }) {
  const { can } = useSession();
  const editable = can("privacy:protect");
  const qc = useQueryClient();
  const key = ["protected", project.id];
  const list = useQuery({ queryKey: key, queryFn: () => endpoints.protectedContent(project.id), retry: false });
  const [path, setPath] = useState("");
  const [action, setAction] = useState<"block" | "l4">("block");
  const [label, setLabel] = useState("");
  const [values, setValues] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [saved, setSaved] = useState(false);
  const [found, setFound] = useState<ProtectedMatch[] | null>(null);

  const run = async (what: string, work: () => Promise<unknown>, changes = true) => {
    setBusy(what);
    setError(null);
    setFound(null);
    try {
      await work();
      if (changes) {
        setSaved(true);
        setPath("");
        setValues("");
        setLabel("");
        await qc.invalidateQueries({ queryKey: key });
      }
    } catch (e) {
      setError(e);
    } finally {
      setBusy(null);
    }
  };
  const name = label.trim() || undefined;
  const entries = list.data?.entries ?? [];

  return (
    <section className="card stack" aria-label={t("protected.title")}>
      <div className="card-h">
        <h2>{t("protected.title")}</h2>
        {entries.some((e) => e.kind === "code") && list.data?.source_available && (
          <Button
            size="sm"
            loading={busy === "check"}
            disabled={busy !== null}
            onClick={() => void run("check", async () => setFound((await endpoints.protectedMatches(project.id)).matches), false)}
          >
            {t("protected.check")}
          </Button>
        )}
      </div>
      <p className="sub">{t("protected.description", { project: project.name })}</p>
      {error !== null && <ErrorBanner what={t("protected.not_changed")} error={error} />}
      {saved && (
        <div className="banner sm" role="status">
          {t("protected.saved")}
        </div>
      )}
      {list.isLoading && <Skeleton />}
      {list.isError && <ErrorBanner what={t("protected.not_loaded")} error={list.error} onRetry={() => void list.refetch()} />}
      {list.data && entries.length === 0 && <p className="sm muted">{t("protected.none")}</p>}
      {entries.map((e) => (
        <div className="guard" key={e.id}>
          <span className="gt">
            <b className="sm">{e.label}</b>
            <br />
            <span className="xs">
              {e.kind === "code"
                ? t("protected.code_line", {
                    functions: fmtInt(e.functions),
                    files: fmtInt(e.files),
                    action: t(e.action === "l4" ? "protected.action_l4" : "protected.action_block"),
                    date: fmtDate(e.created),
                  })
                : t("protected.values_line", { values: fmtInt(e.values), date: fmtDate(e.created) })}
            </span>
          </span>
          {editable && (
            <Button
              size="sm"
              disabled={busy !== null}
              loading={busy === e.id}
              aria-label={t("protected.remove_label", { label: e.label })}
              onClick={() => void run(e.id, () => endpoints.unprotect(project.id, e.id))}
            >
              {t("protected.remove")}
            </Button>
          )}
        </div>
      ))}
      {found &&
        (found.length === 0 ? (
          <p className="sm" role="status">
            {t("protected.no_copies")}
          </p>
        ) : (
          <ul className="sm" role="status">
            {found.map((m) => (
              <li key={`${m.path}:${m.label}:${m.line}`}>
                <span className="mono">{m.path}</span> · {why(m)}
              </li>
            ))}
          </ul>
        ))}
      {!editable && <p className="xs faint">{t("protected.auditors")}</p>}
      {editable && list.data && (
        <div className="stack s12">
          <Field label={t("protected.label")}>
            {(id, d) => <Input id={id} aria-describedby={d} maxLength={64} value={label} onChange={(e) => setLabel(e.target.value)} />}
          </Field>
          {list.data.source_available ? (
            <>
              <Field label={t("protected.path")} help={t("protected.path_hint")}>
                {(id, d) => <Input id={id} aria-describedby={d} className="mono" maxLength={1024} value={path} onChange={(e) => setPath(e.target.value)} />}
              </Field>
              <div className="row">
                <select className="inp sm" aria-label={t("protected.treat_as")} value={action} onChange={(e) => setAction(e.target.value as "block" | "l4")}>
                  <option value="block">{t("protected.action_block")}</option>
                  <option value="l4">{t("protected.action_l4")}</option>
                </select>
                <Button
                  disabled={!path.trim() || busy !== null}
                  loading={busy === "code"}
                  onClick={() => void run("code", () => endpoints.protectCode(project.id, { path: path.trim(), action, label: name }))}
                >
                  {t("protected.add_code")}
                </Button>
              </div>
            </>
          ) : (
            <p className="sm muted">{t("protected.no_source")}</p>
          )}
          <Field label={t("protected.values")} help={t("protected.values_hint")}>
            {(id, d) => (
              <textarea id={id} aria-describedby={d} className="inp mono" rows={3} autoComplete="off" spellCheck={false} value={values} onChange={(e) => setValues(e.target.value)} />
            )}
          </Field>
          <div className="row">
            <Button
              disabled={!values.trim() || busy !== null}
              loading={busy === "values"}
              onClick={() => void run("values", () => endpoints.protectValues(project.id, { values, label: name }))}
            >
              {t("protected.add_values")}
            </Button>
          </div>
        </div>
      )}
    </section>
  );
}
