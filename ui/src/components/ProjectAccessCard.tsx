import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { endpoints } from "@/api/endpoints";
import type { ProjectAccess } from "@/api/types";
import { useSession } from "@/app/session";
import { Button, ErrorBanner, Field, Select, Skeleton, Toggle, useToast } from "@/components/ui";
import { t } from "@/i18n";
import { roleLabel } from "@/lib/permissions";

const SEES_EVERY_PROJECT = ["admin", "auditor"];

/** Who sees a project. Administrators of the organisation change it; everybody else reads it. */
export function ProjectAccessCard({ projectId }: { projectId: string }) {
  const { can, user } = useSession();
  const admin = can("users:admin");
  const toast = useToast();
  const qc = useQueryClient();
  const key = ["project-access", projectId];
  const access = useQuery({ queryKey: key, queryFn: () => endpoints.projectAccess(projectId), retry: false });
  const org = user?.tenant_id ?? "";
  const people = useQuery({
    queryKey: ["org-members", org],
    queryFn: () => endpoints.orgMembers(org),
    enabled: admin && !!org && !!access.data?.restricted,
    retry: false,
  });
  const change = useMutation({
    mutationFn: (ask: () => Promise<ProjectAccess>) => ask(),
    onSuccess: (data) => qc.setQueryData(key, data),
    onError: (e) => toast.error(t("projectAccess.not_changed"), e.message),
  });
  const [chosen, setChosen] = useState("");
  if (access.isError) return <ErrorBanner what={t("projectAccess.not_loaded")} error={access.error} />;
  if (!access.data) return <Skeleton />;
  const { restricted, members } = access.data;
  const inside = new Set(members.map((m) => m.id));
  const others = (people.data ?? []).filter((m) => m.active && !inside.has(m.id) && !SEES_EVERY_PROJECT.includes(m.role));
  return (
    <section className="card stack" aria-labelledby="project-access">
      <h2 id="project-access" style={{ fontSize: 14, fontWeight: 600 }}>
        {t("projectAccess.title")}
      </h2>
      {admin ? (
        <Toggle
          checked={restricted}
          disabled={change.isPending}
          onChange={(on) => change.mutate(() => endpoints.setProjectAccess(projectId, on))}
          label={t("projectAccess.restrict")}
          description={t("projectAccess.restrict_help")}
        />
      ) : (
        <p className="sm">{restricted ? t("projectAccess.is_restricted") : t("projectAccess.is_open")}</p>
      )}
      {restricted && (
        <>
          {members.length === 0 ? (
            <p className="sm faint">{t("projectAccess.nobody")}</p>
          ) : (
            <ul className="stack" style={{ listStyle: "none", margin: 0, padding: 0, gap: 6 }}>
              {members.map((m) => (
                <li key={m.id} className="row between">
                  <span className="sm">
                    {m.display_name} <span className="faint">· {roleLabel(m.role)}</span>
                  </span>
                  {admin && (
                    <Button
                      size="sm"
                      variant="ghost"
                      disabled={change.isPending}
                      aria-label={t("projectAccess.remove_name", { name: m.display_name })}
                      onClick={() => change.mutate(() => endpoints.removeProjectMember(projectId, m.id))}
                    >
                      {t("projectAccess.remove")}
                    </Button>
                  )}
                </li>
              ))}
            </ul>
          )}
          {admin && others.length > 0 && (
            <form
              className="row"
              style={{ alignItems: "end" }}
              onSubmit={(e) => {
                e.preventDefault();
                if (!chosen) return;
                change.mutate(() => endpoints.addProjectMember(projectId, chosen), { onSuccess: () => setChosen("") });
              }}
            >
              <Field label={t("projectAccess.add_label")}>
                {(id) => (
                  <Select id={id} value={chosen} onChange={(e) => setChosen(e.target.value)}>
                    <option value="">{t("projectAccess.choose")}</option>
                    {others.map((m) => (
                      <option key={m.id} value={m.id}>
                        {m.display_name} ({m.username})
                      </option>
                    ))}
                  </Select>
                )}
              </Field>
              <Button type="submit" disabled={!chosen || change.isPending}>
                {t("projectAccess.add")}
              </Button>
            </form>
          )}
        </>
      )}
    </section>
  );
}
