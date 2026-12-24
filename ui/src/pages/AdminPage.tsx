import { useState } from "react";
import { t } from "@/i18n";
import { Navigate, useNavigate, useParams } from "react-router-dom";
import { useCan, useSession } from "@/app/session";
import { useShell } from "@/app/shell-context";
import { Link } from "react-router-dom";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useAudit, useCreateUser, useHealth, useOptional, useProviders, useSettings, useUsers, useVersion } from "@/api/queries";
import { endpoints } from "@/api/endpoints";
import { qk } from "@/api/queries";
import { ROLES, type AuditEvent, type PersonalToken, type Role, type Tenant, type User, type VaultKeyChoice } from "@/api/types";
import { MembersDialog } from "@/components/MembersDialog";
import { roleLabel } from "@/lib/permissions";
import { auditTarget, fmtBytesText, fmtDate, fmtInt, fmtShort, LEVEL_NAME } from "@/lib/display";
import {
  Avatar,
  Button,
  Content,
  Dialog,
  Empty,
  ErrorBanner,
  Field,
  Guard,
  Input,
  MoreLink,
  PageHeader,
  Select,
  Skeleton,
  SkeletonRows,
  StatusDot,
  Tabs,
  useToast,
} from "@/components/ui";

const TABS = [
  { id: "users", label: "Users and roles" },
  { id: "orgs", label: "Organisations" },
  { id: "tokens", label: "API tokens" },
  { id: "keys", label: "Provider keys" },
  { id: "audit", label: "Audit log" },
  { id: "retention", label: "Retention" },
  { id: "health", label: "System health" },
];

/** Admin (SCREENS.md §18): users and roles, keys, audit log, retention, health. */
export default function AdminPage() {
  const { tab = "users" } = useParams();
  const navigate = useNavigate();
  const settings = useSettings().data;
  const [invite, setInvite] = useState(false);
  // An auditor reads the audit log here; everything else on this page is the admin's.
  const isAdmin = useSession().can("users:admin");
  useShell({
    projectPill: settings?.org_name || "Organisation",
    levelPill: settings ? `Default ${settings.default_privacy_level} · ${LEVEL_NAME[settings.default_privacy_level]}` : undefined,
    hideProvider: true,
  });
  if (!isAdmin && tab !== "audit") return <Navigate to="/admin/audit" replace />;
  if (!TABS.some((x) => x.id === tab)) return <Navigate to="/admin" replace />;
  return (
    <Content>
      <PageHeader
        crumbs={[{ label: "Organisation" }, { label: "Admin" }]}
        title={isAdmin ? "Admin" : "Audit log"}
        sub={isAdmin ? undefined : "Read-only for auditors. Users, keys and retention are managed by an admin."}
        actions={
          isAdmin ? (
            <Button variant="primary" onClick={() => setInvite(true)}>
              Invite user
            </Button>
          ) : undefined
        }
      />
      {isAdmin && <Tabs label={t("adminPage.admin_sections")} value={tab} onChange={(t) => navigate(t === "users" ? "/admin" : `/admin/${t}`)} tabs={TABS} />}
      {tab === "users" ? (
        <section className="g g-side">
          <div className="stack s16">
            <UsersTable />
            <div className="g g-2">
              <TokensCard />
              <KeysCard />
            </div>
            <AuditPanel limit={6} />
          </div>
          <div className="stack s16">
            <RetentionCard />
            <HealthCard />
          </div>
        </section>
      ) : tab === "orgs" ? (
        <OrgsPanel />
      ) : tab === "tokens" ? (
        <TokensCard />
      ) : tab === "keys" ? (
        <KeysCard />
      ) : tab === "audit" ? (
        <AuditPanel />
      ) : tab === "retention" ? (
        <RetentionCard />
      ) : (
        <HealthCard />
      )}
      <InviteDialog open={invite} onClose={() => setInvite(false)} />
    </Content>
  );
}

function UsersTable() {
  const q = useUsers();
  const qc = useQueryClient();
  const setRole = useMutation({
    mutationFn: ({ id, role }: { id: string; role: Role }) => endpoints.setRole(id, role),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["users"] }),
  });
  const revokeM = useMutation({
    mutationFn: (id: string) => endpoints.revokeUser(id),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["users"] }),
  });
  const { user: me } = useSession();
  const toast = useToast();
  const [revoke, setRevoke] = useState<User | null>(null);
  const [reset, setReset] = useState<User | null>(null);
  const restoreM = useMutation({
    mutationFn: (id: string) => endpoints.updateUser(id, { active: true }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["users"] }),
  });
  if (q.isError) return <ErrorBanner what="Users could not be loaded." error={q.error} onRetry={() => void q.refetch()} />;
  return (
    <div className="tbl-wrap">
      <table className="tbl">
        <thead>
          <tr>
            <th>{t("adminPage.user")}</th>
            <th>{t("adminPage.role")}</th>
            <th>{t("adminPage.status")}</th>
            <th>{t("adminPage.sign_in")}</th>
            <th>{t("adminPage.last_active")}</th>
            <th><span className="sr-only">{t("adminPage.actions")}</span></th>
          </tr>
        </thead>
        <tbody>
          {q.isLoading ? (
            <SkeletonRows cols={6} rows={3} />
          ) : (
            (q.data ?? []).map((u) => {
              const name = u.display_name || u.full_name || u.username;
              // Someone who runs the server also sees accounts of other organisations; a role is
              // set inside its own organisation.
              const elsewhere = !!u.tenant_id && !!me?.tenant_id && u.tenant_id !== me.tenant_id;
              return (
                <tr key={u.id}>
                  <td>
                    <div className="row">
                      <Avatar name={name} size="sm" />
                      <div>
                        <b className="sm">{name}</b>
                        <div className="xs faint">
                          <span className="mono">{u.username}</span>
                          {u.email ? ` · ${u.email}` : ""}
                        </div>
                      </div>
                    </div>
                  </td>
                  <td>
                    <select
                      className="inp sm"
                      aria-label={`Role of ${name}`}
                      style={{ width: 120 }}
                      value={u.role}
                      disabled={u.id === me?.id || elsewhere || u.active === false || setRole.isPending}
                      title={u.id === me?.id ? "You cannot change your own role." : elsewhere ? t("adminPage.role_in_another_organisation") : u.active === false ? "Access revoked; the account is disabled." : undefined}
                      onChange={(e) => {
                        // Read the choice now: the controlled select snaps back to the old role
                        // until the list reloads, so e.target.value is stale by onSuccess.
                        const next = e.target.value as Role;
                        setRole.mutate(
                          { id: u.id, role: next },
                          {
                            onSuccess: () => toast.success("Role changed", `${name} is now ${roleLabel(next)}. Their sessions and tokens were signed out.`),
                            onError: (err) => toast.error("Role not changed", err.message),
                          },
                        );
                      }}
                    >
                      {ROLES.map((r) => (
                        <option key={r} value={r}>
                          {roleLabel(r)}
                        </option>
                      ))}
                    </select>
                  </td>
                  <td className="sm">{u.active === false ? <StatusDot tone="neutral">{t("adminPage.revoked")}</StatusDot> : <StatusDot tone="ok">{t("adminPage.active")}</StatusDot>}</td>
                  <td className="sm">{t("adminPage.local")}</td>
                  <td className="sm muted">{u.last_login ? fmtShort(u.last_login) : "Never"}</td>
                  <td>
                    {u.id !== me?.id && (
                      <div style={{ display: "flex", flexDirection: "column", alignItems: "flex-end", gap: 2 }}>
                        <button className="btn sm ghost" type="button" onClick={() => setReset(u)}>
                          Reset password
                        </button>
                        {u.active === false ? (
                          <button
                            className="btn sm ghost"
                            type="button"
                            disabled={restoreM.isPending}
                            onClick={() =>
                              restoreM.mutate(u.id, {
                                onSuccess: () => toast.success("Access restored", `${name} can sign in again.`),
                                onError: (e) => toast.error("Not restored", e.message),
                              })
                            }
                          >
                            Restore
                          </button>
                        ) : (
                          <button className="btn sm ghost" type="button" onClick={() => setRevoke(u)}>
                            Revoke
                          </button>
                        )}
                      </div>
                    )}
                  </td>
                </tr>
              );
            })
          )}
        </tbody>
      </table>
      <Dialog
        open={!!revoke}
        onClose={() => setRevoke(null)}
        title={t("adminPage.revoke_access")}
        description={revoke ? `${revoke.display_name || revoke.username} is signed out everywhere and the account is disabled. Their triage history stays.` : undefined}
        footer={
          <>
            <Button variant="ghost" onClick={() => setRevoke(null)}>
              Cancel
            </Button>
            <Button
              variant="danger"
              loading={revokeM.isPending}
              onClick={() =>
                revoke &&
                revokeM.mutate(revoke.id, {
                  onSuccess: () => {
                    toast.success("Access revoked");
                    setRevoke(null);
                  },
                  onError: (e) => toast.error("Not revoked", e.message),
                })
              }
            >
              Revoke
            </Button>
          </>
        }
      />
      <ResetPasswordDialog user={reset} onClose={() => setReset(null)} />
    </div>
  );
}

function ResetPasswordDialog({ user, onClose }: { user: User | null; onClose: () => void }) {
  const toast = useToast();
  const [password, setPassword] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const m = useMutation({ mutationFn: (v: { id: string; password: string }) => endpoints.updateUser(v.id, { password: v.password }) });
  const close = () => {
    setPassword("");
    setErr(null);
    onClose();
  };
  const submit = () => {
    if (!user) return;
    setErr(null);
    if (password.length < 10) return setErr("Password: at least 10 characters.");
    m.mutate(
      { id: user.id, password },
      {
        onSuccess: () => {
          toast.success("Password reset", `${user.display_name || user.username} is signed out everywhere; share the new password through a separate channel. They choose their own when they sign in.`);
          close();
        },
        onError: (e) => setErr(e.message),
      },
    );
  };
  return (
    <Dialog
      open={!!user}
      onClose={close}
      title={t("adminPage.reset_password")}
      description={user ? `Sets a new password for ${user.display_name || user.username} (${user.username}). Their sessions and personal tokens are revoked.` : undefined}
      footer={
        <>
          <Button variant="ghost" onClick={close}>
            Cancel
          </Button>
          <Button variant="primary" loading={m.isPending} onClick={submit}>
            Reset password
          </Button>
        </>
      }
    >
      <Field label={t("adminPage.new_password")} required help={t("adminPage.at_least_10_characters")}>
        {(id, d) => <Input id={id} aria-describedby={d} type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} />}
      </Field>
      {err && <div className="banner bad sm">{err}</div>}
    </Dialog>
  );
}

function TokensCard() {
  const q = useOptional("admin-tokens", endpoints.tokens);
  const qc = useQueryClient();
  const toast = useToast();
  const tokens = (Array.isArray(q.data) ? q.data : []) as PersonalToken[];
  const [confirm, setConfirm] = useState<PersonalToken | null>(null);
  const [busy, setBusy] = useState(false);
  const revoke = (t: PersonalToken) => {
    setBusy(true);
    void endpoints
      .revokeToken(t.id)
      .then(
        () => {
          toast.success("Token revoked", `${t.name}${t.username ? ` (${t.username})` : ""} no longer works.`);
          void qc.invalidateQueries({ queryKey: ["optional", "admin-tokens"] });
        },
        (e: Error) => toast.error("Not revoked", e.message),
      )
      .finally(() => {
        setBusy(false);
        setConfirm(null);
      });
  };
  return (
    <div className="card">
      <Dialog
        open={!!confirm}
        onClose={() => setConfirm(null)}
        title={t("adminPage.revoke_token")}
        description={confirm ? `${confirm.name}${confirm.username ? `, owned by ${confirm.username},` : ""} stops working at once: scripts and CI jobs that use it get 401. This cannot be undone; the owner can create a new token in Settings.` : undefined}
        footer={
          <>
            <Button variant="ghost" onClick={() => setConfirm(null)}>
              Cancel
            </Button>
            <Button variant="danger" loading={busy} onClick={() => confirm && revoke(confirm)}>
              Revoke token
            </Button>
          </>
        }
      />
      <div className="card-h">
        <h2>{t("adminPage.api_tokens")}</h2>
        <Link className="btn sm" to="/settings#tokens">
          + New token
        </Link>
      </div>
      {q.isLoading ? (
        <Skeleton />
      ) : tokens.filter((t) => !t.revoked).length === 0 ? (
        <Empty title={t("adminPage.no_api_tokens")}>{t("adminPage.users_create_personal_tokens_in")}</Empty>
      ) : (
        tokens
          .filter((t) => !t.revoked)
          .map((t) => (
            <div className="guard" key={t.id}>
              <span className="gt">
                <b className="sm" style={{ color: "var(--text)" }}>
                  {t.name}
                </b>
                <br />
                <span className="xs">
                  {t.username ?? ""} · {t.expires_at ? `expires ${fmtDate(t.expires_at)}` : "no expiry"}
                  {t.last_used_at ? ` · used ${fmtShort(t.last_used_at)}` : ""}
                </span>
              </span>
              <span className="mono xs faint">{t.prefix ? `${t.prefix}…` : ""}</span>
              <button
                className="btn sm ghost"
                type="button"
                onClick={() => setConfirm(t)}
              >
                Revoke
              </button>
            </div>
          ))
      )}
    </div>
  );
}

function KeysCard() {
  const providers = useProviders().data;
  const refs = (providers ?? []).flatMap((p) => (p.key_refs ?? []).map((r) => ({ p, r })));
  return (
    <div className="card">
      <div className="card-h">
        <h2>{t("adminPage.provider_keys")}</h2>
        <MoreLink to="/providers">{t("adminPage.providers")}</MoreLink>
      </div>
      {!providers ? (
        <Skeleton />
      ) : refs.length === 0 ? (
        <Empty title={t("adminPage.no_key_references")}>{t("adminPage.local_and_mock_providers_need")}</Empty>
      ) : (
        refs.map(({ p, r }) => (
          <div className="guard" key={`${p.id}-${r}`}>
            <span className="gt">
              <b className="sm" style={{ color: "var(--text)" }}>
                {p.name}
              </b>
              <br />
              <span className="mono xs">{r}</span>
            </span>
            <StatusDot tone={p.configured ? "ok" : "bad"} className="xs">
              {p.configured ? "present" : "missing"}
            </StatusDot>
          </div>
        ))
      )}
      <p className="xs faint" style={{ marginTop: 8 }}>
        References are read at request time and never written to logs or the ledger.
      </p>
      <SealedKeys />
    </div>
  );
}

/** Keys saved through the server: sealed with the organisation's own key, shown only by fingerprint. */
export function SealedKeys() {
  const q = useOptional("sealed-keys", endpoints.sealedKeys);
  const qc = useQueryClient();
  const toast = useToast();
  const targets = useOptional("sealed-key-targets", endpoints.sealedKeyTargets).data ?? [];
  const [provider, setProvider] = useState("");
  const [model, setModel] = useState("");
  const [apiKey, setApiKey] = useState("");
  const [busy, setBusy] = useState(false);
  const [leaving, setLeaving] = useState<string | null>(null);
  const keys = q.data ?? [];
  const target = targets.find((x) => x.id === provider);
  const nameOf = (id: string) => targets.find((x) => x.id === id)?.name ?? id;
  // Which providers can be used follows from the keys, so the provider list is read again too.
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["optional", "sealed-keys"] });
    void qc.invalidateQueries({ queryKey: qk.providers });
  };
  const save = () => {
    setBusy(true);
    void endpoints
      .putSealedKey(provider, apiKey, model.trim())
      .then(
        (k) => {
          toast.success("Key saved", `Scans of this organisation with ${nameOf(k.provider_id)} use it from now on. Fingerprint ${k.key_fingerprint ?? "—"}.`);
          setApiKey("");
          setProvider("");
          setModel("");
          refresh();
        },
        (e: Error) => toast.error("Not saved", e.message),
      )
      .finally(() => setBusy(false));
  };
  const remove = (id: string) =>
    void endpoints.deleteSealedKey(id).then(
      () => {
        toast.success("Key deleted", nameOf(id));
        setLeaving(null);
        refresh();
      },
      (e: Error) => toast.error("Not deleted", e.message),
    );
  return (
    <div className="stack s8" style={{ marginTop: 12 }}>
      <h3 className="sm">{t("adminPage.sealed_keys")}</h3>
      <p className="xs faint">{t("adminPage.sealed_keys_are_used_for")}</p>
      {keys.length === 0 ? (
        <p className="xs muted">{t("adminPage.no_key_is_stored_on")}</p>
      ) : (
        keys.map((k) => (
          <div className="guard" key={k.provider_id}>
            <span className="gt">
              <b className="sm" style={{ color: "var(--text)" }}>
                {nameOf(k.provider_id)}
              </b>
              <br />
              <span className="mono xs">
                fingerprint {k.key_fingerprint ?? "—"}
                {k.model ? ` · ${k.model}` : ""}
              </span>
            </span>
            <button className="btn sm ghost" type="button" aria-label={`Delete the key for ${nameOf(k.provider_id)}`} onClick={() => setLeaving(k.provider_id)}>
              Delete
            </button>
          </div>
        ))
      )}
      <div className="g g-2">
        <Field label={t("adminPage.provider")}>
          {(id, d) => (
            <select id={id} aria-describedby={d} className="inp" value={provider} onChange={(e) => setProvider(e.target.value)}>
              <option value="">{t("adminPage.choose_a_provider")}</option>
              {targets.map((x) => (
                <option key={x.id} value={x.id}>
                  {x.name}
                </option>
              ))}
            </select>
          )}
        </Field>
        <Field label={t("adminPage.model")} required={!!target && !target.default_model} help={target?.default_model ? `Leave empty for ${target.default_model}.` : t("adminPage.the_model_scans_ask_for")}>
          {(id, d) => <Input id={id} aria-describedby={d} value={model} onChange={(e) => setModel(e.target.value)} autoComplete="off" mono />}
        </Field>
        <Field label={t("adminPage.api_key")} help={t("adminPage.sealed_at_once_it_is")}>
          {(id, d) => <Input id={id} aria-describedby={d} type="password" value={apiKey} onChange={(e) => setApiKey(e.target.value)} autoComplete="off" />}
        </Field>
      </div>
      <div>
        <Button loading={busy} disabled={!target || apiKey.length < 8 || (!target.default_model && !model.trim())} onClick={save}>
          Save key
        </Button>
      </div>
      <Dialog
        open={leaving !== null}
        onClose={() => setLeaving(null)}
        title={t("adminPage.delete_this_key")}
        description={`Scans of this organisation can no longer use ${nameOf(leaving ?? "")} with it. The key cannot be shown or restored; to undo this you save it again.`}
        footer={
          <>
            <Button variant="ghost" onClick={() => setLeaving(null)}>
              Cancel
            </Button>
            <Button variant="danger" onClick={() => leaving && remove(leaving)}>
              Delete key
            </Button>
          </>
        }
      />
    </div>
  );
}

function AuditPanel({ limit }: { limit?: number }) {
  const q = useAudit();
  const events = (q.data?.events ?? []).slice(0, limit ?? 200);
  const toast = useToast();
  const [exporting, setExporting] = useState(false);
  // The table shows the newest events; the export pages through the whole log.
  const exportLog = async () => {
    setExporting(true);
    const all: AuditEvent[] = [];
    try {
      for (;;) {
        const page = await endpoints.audit(1000, all.length);
        all.push(...page.events);
        if (!page.events.length || all.length >= (page.total ?? 0)) break;
      }
    } catch (e) {
      toast.error("Audit log export failed", e instanceof Error ? e.message : undefined);
      return;
    } finally {
      setExporting(false);
    }
    const blob = new Blob([all.map((e) => JSON.stringify(e)).join("\n") + "\n"], { type: "application/x-ndjson" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "codekavach-audit.jsonl";
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  };
  return (
    <div className="stack">
      <div className="row between">
        <div className="row">
          <h2 style={{ fontSize: 14, fontWeight: 600 }}>{t("adminPage.audit_log")}</h2>
          {q.data?.chain_intact !== undefined && (
            <StatusDot tone={q.data.chain_intact ? "ok" : "bad"} className="xs">
              {q.data.chain_intact ? "chain ok" : "chain broken"}
            </StatusDot>
          )}
        </div>
        <Button size="sm" onClick={() => void exportLog()} loading={exporting} disabled={!q.data?.events.length} title={t("adminPage.download_every_audit_event_as")}>
          Export
        </Button>
      </div>
      {q.isError ? (
        <ErrorBanner what="The audit log could not be loaded." error={q.error} />
      ) : (
        <div className="tbl-wrap">
          <table className="tbl">
            <thead>
              <tr>
                <th>{t("adminPage.time")}</th>
                <th>{t("adminPage.actor")}</th>
                <th>{t("adminPage.action")}</th>
                <th>{t("adminPage.target")}</th>
                <th>{t("adminPage.source")}</th>
              </tr>
            </thead>
            <tbody>
              {q.isLoading ? (
                <SkeletonRows cols={5} rows={3} />
              ) : (
                events.map((e: AuditEvent) => (
                  <tr key={e.id}>
                    <td className="mono sm">{fmtShort(e.at)}</td>
                    <td className="sm">{e.actor}</td>
                    <td className="sm">
                      {e.action}
                      {e.outcome && e.outcome !== "allowed" ? <span className="badc"> · {e.outcome}</span> : null}
                    </td>
                    <td className="mono xs" title={e.resource || undefined}>{auditTarget(e.resource)}</td>
                    <td className="mono xs">{e.client || "local"}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
          {!q.isLoading && events.length === 0 && <Empty title={t("adminPage.no_audit_events_yet")} />}
          {!!q.data?.total && q.data.total > events.length && (
            <p className="xs faint" style={{ padding: "8px 12px" }}>
              Showing the newest {fmtInt(events.length)} of {fmtInt(q.data.total)} events. Export downloads all of them.
            </p>
          )}
        </div>
      )}
    </div>
  );
}

function RetentionCard() {
  const vault = useOptional("vault", endpoints.vault).data;
  const ret = useOptional("retention", endpoints.retention).data;
  const runsServer = useCan("settings:write");
  const rotated = vault?.vaults.map((v) => v.rotated_at).filter((x): x is string => !!x).sort().pop();
  return (
    <div className="card stack">
      <h2>{t("adminPage.data_retention_and_vault")}</h2>
      {!vault && !ret ? (
        <p className="sm muted">{t("adminPage.scans_findings_and_ledgers_are")}</p>
      ) : (
        <dl className="dl sm">
          {ret && (
            <>
              <dt>{t("adminPage.scans_kept")}</dt>
              <dd>
                {fmtInt(ret.scans)} · {fmtBytesText((ret.scans_bytes ?? 0) + (ret.uploads_bytes ?? 0) + (ret.database_bytes ?? 0))}
              </dd>
              <dt>{t("adminPage.oldest_scan")}</dt>
              <dd>{fmtDate(ret.oldest_scan_at)}</dd>
              <dt>{t("adminPage.vault_retention")}</dt>
              <dd>{ret.vault_retention_days ? `${ret.vault_retention_days} days, then purge` : "kept with each scan"}</dd>
            </>
          )}
          {vault && (
            <>
              <dt>{t("adminPage.vault_key")}</dt>
              <dd className="mono xs">{vault.key_source ?? vault.vaults[0]?.key_source ?? "—"} · AES-256-GCM</dd>
              <dt>{t("adminPage.last_rotated")}</dt>
              <dd>{rotated ? fmtDate(rotated) : "never"}</dd>
              <dt>{t("adminPage.vault_size")}</dt>
              <dd>
                {fmtInt(vault.records)} mappings · {fmtInt(vault.count)} scans
              </dd>
            </>
          )}
        </dl>
      )}
      {ret?.audit_retention_days && runsServer ? <RetentionSweepButton days={ret.audit_retention_days} /> : null}
      <p className="xs faint">
        {ret?.how_to_purge ? `Purging is an API action, kept out of the dashboard on purpose: ${ret.how_to_purge}. ` : ""}Purging a vault means old verdicts can no longer be mapped back to real names.
        Reports already generated are unaffected.
      </p>
    </div>
  );
}

function RetentionSweepButton({ days }: { days: number }) {
  const toast = useToast();
  const qc = useQueryClient();
  const [busy, setBusy] = useState(false);
  const sweep = () => {
    setBusy(true);
    void endpoints
      .sweepRetention()
      .then(
        (r) => {
          toast.success("Retention applied", `${fmtInt(r.removed.audit_events)} audit events and ${fmtInt(r.removed.report_artefacts)} report records older than ${r.retention_days} days removed.`);
          void qc.invalidateQueries({ queryKey: ["optional", "retention"] });
        },
        (e: Error) => toast.error("Not applied", e.message),
      )
      .finally(() => setBusy(false));
  };
  return (
    <div className="guard">
      <span className="gt sm">Audit events and report records are kept {days} days, then removed at each start.</span>
      <Button variant="ghost" loading={busy} onClick={sweep}>
        Apply now
      </Button>
    </div>
  );
}

function HealthCard() {
  // The server's own checks are for those who run it; others see that it answers.
  const sys = useOptional("system-health", endpoints.systemHealth, useCan("settings:write"));
  const h = useHealth();
  const v = useVersion().data;
  const checks = (sys.data?.checks ?? []).filter((c) => c.status !== "skip");
  return (
    <div className="card">
      <div className="card-h">
        <h2>{t("adminPage.system_health")}</h2>
        <span className="mono xs faint">codekavach doctor{v ? ` · v${v.version}` : ""}</span>
      </div>
      {sys.isLoading || h.isLoading ? (
        <Skeleton />
      ) : checks.length ? (
        checks.slice(0, 10).map((c) => (
          <Guard key={c.name} result={c.status === "pass" ? "pass" : <span className="note-w">{c.status === "warn" ? "Low" : c.status}</span>}>
            {c.name.replace(/^server:/, "").replace(/_/g, " ")}
            {c.summary ? ` · ${c.summary}` : ""}
          </Guard>
        ))
      ) : h.data ? (
        <>
          <Guard result={h.data.status === "ok" ? "pass" : <span className="note-w">{h.data.status}</span>}>{t("adminPage.api_server")}</Guard>
          <Guard result={h.data.database === "ok" ? "pass" : <span className="note-w">{String(h.data.database ?? "unknown")}</span>}>{t("adminPage.database_and_migrations")}</Guard>
        </>
      ) : (
        <ErrorBanner what="Health could not be read." error={h.error} />
      )}
    </div>
  );
}

function OrgsPanel() {
  const settings = useSettings().data;
  return (
    <div className="stack s16">
      <TenantsCard />
      <OrgDefaultsCard settings={settings} />
    </div>
  );
}

type Custody = Tenant["vault_key_custody"];
type VaultKeyForm = { custody: Custody; ref: string; keyId: string };
const OWN_KEY: VaultKeyForm = { custody: "operator", ref: "", keyId: "" };
const CUSTODY_LABEL: Record<Custody, () => string> = {
  operator: () => t("adminPage.custody_operator"),
  tenant_passphrase: () => t("adminPage.custody_tenant_passphrase"),
  external_kms: () => t("adminPage.custody_external_kms"),
};
const CUSTODY_HELP: Record<Custody, () => string> = {
  operator: () => t("adminPage.custody_operator_help"),
  tenant_passphrase: () => t("adminPage.custody_tenant_passphrase_help"),
  external_kms: () => t("adminPage.custody_external_kms_help"),
};

/** The form as the server takes it: only what the chosen custody uses. */
function vaultKeyBody({ custody, ref, keyId }: VaultKeyForm): VaultKeyChoice {
  return {
    ...(custody === "operator" ? {} : { vault_key_custody: custody }),
    ...(custody !== "tenant_passphrase" && ref.trim() ? { vault_key_ref: ref.trim() } : {}),
    ...(custody === "external_kms" ? { vault_key_id: keyId.trim() } : {}),
  };
}

const vaultKeyComplete = (form: VaultKeyForm) =>
  form.custody !== "external_kms" || Boolean(form.ref.trim() && form.keyId.trim());

function VaultKeyFields({ form, onChange }: { form: VaultKeyForm; onChange: (form: VaultKeyForm) => void }) {
  return (
    <>
      <Field label={t("adminPage.vault_key_custody")} help={CUSTODY_HELP[form.custody]()}>
        {(id, d) => (
          <Select id={id} aria-describedby={d} value={form.custody} onChange={(e) => onChange({ ...form, custody: e.target.value as Custody })}>
            {(Object.keys(CUSTODY_LABEL) as Custody[]).map((custody) => (
              <option key={custody} value={custody}>
                {CUSTODY_LABEL[custody]()}
              </option>
            ))}
          </Select>
        )}
      </Field>
      {form.custody === "external_kms" && (
        <Field label={t("adminPage.vault_key_id")}>
          {(id, d) => <Input id={id} aria-describedby={d} value={form.keyId} onChange={(e) => onChange({ ...form, keyId: e.target.value })} autoComplete="off" mono />}
        </Field>
      )}
      {form.custody !== "tenant_passphrase" && (
        <Field
          label={form.custody === "external_kms" ? t("adminPage.vault_key_credential") : t("adminPage.vault_key_passphrase_ref")}
          help={t("adminPage.vault_key_ref_help")}
        >
          {(id, d) => <Input id={id} aria-describedby={d} value={form.ref} onChange={(e) => onChange({ ...form, ref: e.target.value })} autoComplete="off" mono />}
        </Field>
      )}
    </>
  );
}

/** Change who holds the vault key of one organisation's new scans. */
function VaultKeyDialog({ org, onClose }: { org: Tenant; onClose: () => void }) {
  const qc = useQueryClient();
  const toast = useToast();
  const [form, setForm] = useState<VaultKeyForm>({ custody: org.vault_key_custody, ref: org.vault_key_ref ?? "", keyId: org.vault_key_id ?? "" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const save = async () => {
    setBusy(true);
    setError(null);
    try {
      await endpoints.setVaultKey(org.id, { vault_key_custody: form.custody, ...vaultKeyBody(form) });
      void qc.invalidateQueries({ queryKey: ["optional", "orgs"] });
      toast.success(t("adminPage.vault_key_changed"), org.name);
      onClose();
    } catch (e) {
      setError(e instanceof Error ? e.message : t("adminPage.vault_key_not_changed"));
      setBusy(false);
    }
  };
  return (
    <Dialog
      open
      onClose={onClose}
      title={t("adminPage.vault_key_of", { name: org.name })}
      description={t("adminPage.vault_key_new_scans")}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t("adminPage.vault_key_cancel")}
          </Button>
          <Button variant="primary" loading={busy} disabled={!vaultKeyComplete(form)} onClick={() => void save()}>
            {t("adminPage.vault_key_save")}
          </Button>
        </>
      }
    >
      <div className="stack s12">
        {error && (
          <div className="banner bad sm" role="alert">
            {error}
          </div>
        )}
        <VaultKeyFields form={form} onChange={setForm} />
      </div>
    </Dialog>
  );
}

/** Organisations (tenants) the admin belongs to, and a form to add one. */
export function TenantsCard() {
  const q = useOptional("orgs", endpoints.orgs);
  const mayAdd = useCan("settings:write");
  const { reload } = useSession();
  const qc = useQueryClient();
  const toast = useToast();
  const [form, setForm] = useState({ name: "", slug: "" });
  const [vaultKey, setVaultKey] = useState(OWN_KEY);
  const [changing, setChanging] = useState<Tenant | null>(null);
  const [staffing, setStaffing] = useState<Tenant | null>(null);
  const [busy, setBusy] = useState(false);
  const slugOk = /^[a-z0-9][a-z0-9-]{1,62}$/.test(form.slug);
  const create = () => {
    setBusy(true);
    void endpoints
      .createOrg({ name: form.name.trim(), slug: form.slug, ...vaultKeyBody(vaultKey) })
      .then(
        (org) => {
          toast.success("Organisation added", `${org.name} (${org.slug}). You are its admin.`);
          setForm({ name: "", slug: "" });
          setVaultKey(OWN_KEY);
          void qc.invalidateQueries({ queryKey: ["optional", "orgs"] });
          void reload(); // the new organisation joins the switcher in the top bar
        },
        (e: Error) => toast.error("Not added", e.message),
      )
      .finally(() => setBusy(false));
  };
  const tenants = q.data ?? [];
  return (
    <div className="card stack s8">
      <div className="card-h">
        <h2>{t("adminPage.organisations")}</h2>
      </div>
      {q.isLoading ? (
        <Skeleton />
      ) : tenants.length === 0 ? (
        <Empty title={t("adminPage.one_organisation")}>{t("adminPage.this_server_has_only_its")}</Empty>
      ) : (
        tenants.map((org) => (
          <div className="guard" key={org.id}>
            <span className="gt">
              <b className="sm" style={{ color: "var(--text)" }}>
                {org.name}
              </b>
              <br />
              <span className="mono xs">
                {org.slug} · {t("adminPage.vault_key_held", { by: CUSTODY_LABEL[org.vault_key_custody]() })}
              </span>
            </span>
            <span className="xs faint">{org.role ? roleLabel(org.role as Role) : ""}</span>
            {org.role === "admin" && (
              <Button size="sm" onClick={() => setStaffing(org)} aria-label={t("adminPage.members_of", { name: org.name })}>
                {t("adminPage.members")}
              </Button>
            )}
            {mayAdd && (
              <Button size="sm" onClick={() => setChanging(org)} aria-label={t("adminPage.change_vault_key_of", { name: org.name })}>
                {t("adminPage.change_vault_key")}
              </Button>
            )}
          </div>
        ))
      )}
      {mayAdd && (
        <>
          <div className="g g-2">
            <Field label={t("adminPage.name")}>
              {(id, d) => <Input id={id} aria-describedby={d} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} autoComplete="off" />}
            </Field>
            <Field label={t("adminPage.short_name")} help={t("adminPage.lower_case_letters_digits_and")} error={form.slug && !slugOk ? "Use 2 to 63 lower-case letters, digits or hyphens." : undefined}>
              {(id, d) => <Input id={id} aria-describedby={d} value={form.slug} onChange={(e) => setForm({ ...form, slug: e.target.value })} autoComplete="off" mono />}
            </Field>
            <VaultKeyFields form={vaultKey} onChange={setVaultKey} />
          </div>
          <div>
            <Button loading={busy} disabled={!form.name.trim() || !slugOk || !vaultKeyComplete(vaultKey)} onClick={create}>
              Add organisation
            </Button>
          </div>
        </>
      )}
      {staffing && <MembersDialog org={staffing} onClose={() => setStaffing(null)} />}
      {changing && <VaultKeyDialog org={changing} onClose={() => setChanging(null)} />}
      <p className="xs faint">{t("adminPage.projects_scans_and_findings_of")}</p>
    </div>
  );
}

function OrgDefaultsCard({ settings }: { settings: ReturnType<typeof useSettings>["data"] }) {
  return (
    <div className="card">
      <div className="card-h">
        <h2>{t("adminPage.defaults")}</h2>
      </div>
      {settings ? (
        <dl className="dl">
          <dt>{t("adminPage.name")}</dt>
          <dd>{settings.org_name || <span className="faint">{t("adminPage.name_not_set")}</span>}</dd>
          <dt>{t("adminPage.default_level")}</dt>
          <dd>
            {settings.default_privacy_level} · {LEVEL_NAME[settings.default_privacy_level]}
          </dd>
          <dt>{t("adminPage.default_provider")}</dt>
          <dd>{settings.default_provider}</dd>
        </dl>
      ) : (
        <Skeleton />
      )}
      <p className="xs faint" style={{ marginTop: 12 }}>
        Defaults of the default organisation. Edit them in Settings.
      </p>
    </div>
  );
}

function InviteDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const create = useCreateUser();
  const toast = useToast();
  const [form, setForm] = useState({ username: "", display_name: "", email: "", password: "", role: "developer" as Role });
  const [err, setErr] = useState<string | null>(null);
  const [errors, setErrors] = useState<InviteErrors>({});
  const submit = async () => {
    setErr(null);
    // Every field is checked at once, so the admin fixes all of them in one pass.
    const found = inviteErrors(form);
    setErrors(found);
    if (Object.keys(found).length) return;
    try {
      await create.mutateAsync({ ...form, email: form.email.trim() });
      toast.success("User created", `${form.username} can sign in now and chooses their own password then.`);
      setForm({ username: "", display_name: "", email: "", password: "", role: "developer" });
      setErrors({});
      onClose();
    } catch (e) {
      setErr(e instanceof Error ? e.message : "The user was not created.");
    }
  };
  return (
    <Dialog
      open={open}
      onClose={onClose}
      title={t("adminPage.invite_user")}
      description={t("adminPage.creates_a_local_account_share")}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" loading={create.isPending} onClick={() => void submit()}>
            Create user
          </Button>
        </>
      }
    >
      <div className="g g-2" style={{ gap: 12 }}>
        <Field label={t("adminPage.username")} required error={errors.username}>
          {(id, d) => <Input id={id} aria-describedby={d} aria-invalid={!!errors.username || undefined} value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} autoComplete="off" />}
        </Field>
        <Field label={t("adminPage.display_name")}>
          {(id) => <Input id={id} value={form.display_name} onChange={(e) => setForm({ ...form, display_name: e.target.value })} />}
        </Field>
        <Field label={t("adminPage.email")} error={errors.email}>
          {(id, d) => <Input id={id} aria-describedby={d} aria-invalid={!!errors.email || undefined} type="email" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} />}
        </Field>
        <Field label={t("adminPage.role")}>
          {(id) => (
            <select id={id} className="inp" value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value as Role })}>
              {ROLES.map((r) => (
                <option key={r} value={r}>
                  {roleLabel(r)}
                </option>
              ))}
            </select>
          )}
        </Field>
      </div>
      <Field label={t("adminPage.initial_password")} required help={t("adminPage.at_least_10_characters")} error={errors.password}>
        {(id, d) => <Input id={id} aria-describedby={d} aria-invalid={!!errors.password || undefined} type="password" autoComplete="new-password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} />}
      </Field>
      {Object.keys(errors).length > 1 && (
        <div className="banner bad sm" role="status">
          {Object.keys(errors).length} fields need attention.
        </div>
      )}
      {err && <div className="banner bad sm">{err}</div>}
    </Dialog>
  );
}

type InviteErrors = Partial<Record<"username" | "email" | "password", string>>;

/** Every problem with the invite form, by field; empty when it can be sent. */
function inviteErrors(form: { username: string; email: string; password: string }): InviteErrors {
  const errors: InviteErrors = {};
  if (!/^[a-z0-9._-]{3,}$/i.test(form.username)) errors.username = "At least 3 letters, digits, dots, dashes or underscores.";
  const email = form.email.trim();
  if (email && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) errors.email = "Enter a full address, for example name@example.com, or leave it empty.";
  if (form.password.length < 10) errors.password = "At least 10 characters."; // pragma: allowlist secret
  return errors;
}
