import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { endpoints } from "@/api/endpoints";
import { ROLES, type Role, type Tenant } from "@/api/types";
import { useSession } from "@/app/session";
import { roleLabel } from "@/lib/permissions";
import { t } from "@/i18n";
import { Button, Dialog, ErrorBanner, Field, Select, Skeleton, useToast } from "@/components/ui";

function RoleOptions() {
  return (
    <>
      {ROLES.map((r) => (
        <option key={r} value={r}>
          {roleLabel(r)}
        </option>
      ))}
    </>
  );
}

/** Who belongs to one organisation, and with which role; for its administrators. */
export function MembersDialog({ org, onClose }: { org: Tenant; onClose: () => void }) {
  const { user: me } = useSession();
  const qc = useQueryClient();
  const toast = useToast();
  const key = ["org-members", org.id];
  const members = useQuery({ queryKey: key, queryFn: () => endpoints.orgMembers(org.id), retry: false });
  // Only someone who runs the server sees, and may bring in, accounts of other organisations.
  const accounts = useQuery({ queryKey: ["users"], queryFn: endpoints.users, enabled: !!me?.operator, retry: false });
  const [adding, setAdding] = useState<{ id: string; role: Role }>({ id: "", role: "developer" });
  const [leaving, setLeaving] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const change = async (work: () => Promise<unknown>, done: string, who: string) => {
    setBusy(true);
    try {
      await work();
      toast.success(done, who);
      setLeaving(null);
      setAdding({ id: "", role: "developer" });
      await Promise.all([qc.invalidateQueries({ queryKey: key }), qc.invalidateQueries({ queryKey: ["users"] })]);
    } catch (e) {
      toast.error(t("members.not_changed"), e instanceof Error ? e.message : undefined);
    } finally {
      setBusy(false);
    }
  };

  const inside = new Set(members.data?.map((m) => m.id));
  const others = (accounts.data ?? []).filter((u) => !inside.has(u.id) && u.active !== false);
  return (
    <Dialog
      open
      onClose={onClose}
      title={t("members.title", { name: org.name })}
      footer={
        <Button variant="ghost" onClick={onClose}>
          {t("members.close")}
        </Button>
      }
    >
      <div className="stack s12">
        {members.isError && <ErrorBanner what={t("members.not_loaded")} error={members.error} onRetry={() => void members.refetch()} />}
        {members.isLoading && <Skeleton />}
        {members.data?.map((m) => (
          <div className="guard" key={m.id}>
            <span className="gt">
              <b className="sm" style={{ color: "var(--text)" }}>
                {m.display_name}
              </b>
              <br />
              <span className="mono xs">
                {m.username}
                {m.active ? "" : ` · ${t("members.disabled")}`}
              </span>
            </span>
            {leaving === m.id ? (
              <span className="row" role="group" aria-label={t("members.really_remove", { name: m.display_name })}>
                <Button size="sm" onClick={() => setLeaving(null)}>
                  {t("members.keep")}
                </Button>
                <Button size="sm" variant="danger" loading={busy} onClick={() => void change(() => endpoints.removeMember(org.id, m.id), t("members.removed"), m.display_name)}>
                  {t("members.remove_now")}
                </Button>
              </span>
            ) : (
              <span className="row">
                <select
                  className="inp sm"
                  style={{ width: 120 }}
                  aria-label={t("members.role_of", { name: m.display_name })}
                  value={m.role}
                  disabled={busy || m.id === me?.id}
                  title={m.id === me?.id ? t("members.not_your_own_role") : undefined}
                  onChange={(e) => {
                    const role = e.target.value as Role;
                    void change(() => endpoints.setMember(org.id, m.id, role), t("members.role_changed"), `${m.display_name}: ${roleLabel(role)}`);
                  }}
                >
                  <RoleOptions />
                </select>
                {m.id !== me?.id && (
                  <Button size="sm" onClick={() => setLeaving(m.id)} aria-label={t("members.remove_name", { name: m.display_name })}>
                    {t("members.remove")}
                  </Button>
                )}
              </span>
            )}
          </div>
        ))}
        {me?.operator ? (
          <div className="g g-2" style={{ alignItems: "end" }}>
            <Field label={t("members.account")}>
              {(id, d) => (
                <Select id={id} aria-describedby={d} value={adding.id} onChange={(e) => setAdding({ ...adding, id: e.target.value })}>
                  <option value="">{others.length ? t("members.choose_account") : t("members.everybody_is_in")}</option>
                  {others.map((u) => (
                    <option key={u.id} value={u.id}>
                      {u.display_name && u.display_name !== u.username ? `${u.display_name} (${u.username})` : u.username}
                    </option>
                  ))}
                </Select>
              )}
            </Field>
            <Field label={t("members.role")}>
              {(id, d) => (
                <Select id={id} aria-describedby={d} value={adding.role} onChange={(e) => setAdding({ ...adding, role: e.target.value as Role })}>
                  <RoleOptions />
                </Select>
              )}
            </Field>
            <div>
              <Button
                variant="primary"
                disabled={!adding.id}
                loading={busy}
                onClick={() =>
                  void change(() => endpoints.setMember(org.id, adding.id, adding.role), t("members.added"), others.find((u) => u.id === adding.id)?.username ?? "")
                }
              >
                {t("members.add")}
              </Button>
            </div>
          </div>
        ) : (
          <p className="xs faint">{t("members.invite_instead")}</p>
        )}
      </div>
    </Dialog>
  );
}
