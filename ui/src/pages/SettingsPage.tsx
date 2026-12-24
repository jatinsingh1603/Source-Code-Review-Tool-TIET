import { useEffect, useMemo, useState } from "react";
import { t } from "@/i18n";
import { useSession } from "@/app/session";
import { useQueryClient } from "@tanstack/react-query";
import { useOptional, useProviders, useSaveReportText, useSaveSettings, useSettings } from "@/api/queries";
import { endpoints } from "@/api/endpoints";
import { PRIVACY_LEVELS, type LocalRouting, type PersonalToken, type PrivacyLevel, type ReportText, type Settings } from "@/api/types";
import { roleLabel } from "@/lib/permissions";
import { fmtDate, LEVEL_NAME } from "@/lib/display";
import { atLeastAsStrict } from "@/lib/format";
import { HOSTED_PREVIEW } from "@/lib/env";
import { prefsFromServer, readPrefs, writePrefs, type Prefs } from "@/lib/prefs";
import { Avatar, Button, Content, Field, Input, Segmented, Skeleton, useToast } from "@/components/ui";
import { newPasswordProblem } from "@/lib/validate";

const SECTIONS: [string, string][] = [
  ["profile", "Profile"],
  ["appearance", "Appearance"],
  ["notifications", "Notifications"],
  ["password", "Password"],
  ["tokens", "CLI and API tokens"],
  ["region", "Region"],
];
const ORG_SECTION: [string, string] = ["organisation", "Organisation defaults"];
const EMAIL_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;

const ZONES = ["Asia/Kolkata", "UTC", "Australia/Sydney", "Europe/London"];

const EVENTS: [string, string][] = [
  ["critical_finding", "New Critical or High finding"],
  ["finding_assigned", "Finding assigned to me"],
  ["privacy_blocked", "Privacy step failed or payload blocked"],
  ["exposure_budget", "Exposure budget above 80%"],
  ["ledger_verification_failed", "Ledger verification failed"],
  ["scan_completed", "Scan completed"],
  ["scan_failed", "Scan failed"],
];

/** Settings (SCREENS.md §19): personal sections as anchors, plus organisation defaults for admins. */
export default function SettingsPage() {
  const { user, can, reload } = useSession();
  const toast = useToast();
  const qc = useQueryClient();
  const serverPrefs = useOptional("me-prefs", endpoints.myPreferences).data;
  const serverNotif = useOptional("me-notif", endpoints.myNotifications).data?.events;
  const tokensQ = useOptional("me-tokens", endpoints.myTokens);
  const [newToken, setNewToken] = useState<string | null>(null);
  const [tokenName, setTokenName] = useState("");
  const [busy, setBusy] = useState(false);
  const [active, setActive] = useState("profile");
  const [prefs, setPrefs] = useState<Prefs>(readPrefs);
  const [name, setName] = useState(user?.display_name ?? user?.full_name ?? "");
  const [email, setEmail] = useState(user?.email ?? "");
  const orgAdmin = can("settings:write");
  const reportAdmin = can("users:admin");
  const sections = useMemo(() => (orgAdmin || reportAdmin ? [...SECTIONS, ORG_SECTION] : SECTIONS), [orgAdmin, reportAdmin]);
  const [notif, setNotif] = useState<Record<string, boolean>>({});
  const [dirty, setDirty] = useState(false);

  // The fields hold the account as it is known; a save must never send blanks for one still loading.
  const known = user?.username;
  useEffect(() => {
    setName(user?.display_name ?? user?.full_name ?? "");
    setEmail(user?.email ?? "");
    // eslint-disable-next-line react-hooks/exhaustive-deps -- a refreshed session keeps what is being typed
  }, [known]);
  useEffect(() => {
    if (!serverPrefs) return;
    setPrefs((p) => prefsFromServer(serverPrefs, p));
  }, [serverPrefs]);
  useEffect(() => {
    if (serverNotif) setNotif(Object.fromEntries(Object.entries(serverNotif).map(([k, v]) => [k, v.in_app])));
  }, [serverNotif]);

  // Arriving with a #section (Admin's "+ New token" links to #tokens): on a fresh load this page
  // renders after the shell's scroll (it is loaded lazily), so it scrolls to the section itself.
  useEffect(() => {
    const id = window.location.hash.slice(1);
    const el = id ? document.getElementById(id) : null;
    if (!el) return;
    el.scrollIntoView({ block: "start" });
    setActive(id);
  }, []);

  useEffect(() => {
    const els = sections.map(([id]) => document.getElementById(id)).filter((x): x is HTMLElement => !!x);
    const obs = new IntersectionObserver(
      (entries) => {
        const vis = entries.filter((e) => e.isIntersecting).sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top)[0];
        if (vis) setActive(vis.target.id);
      },
      { rootMargin: "-10% 0px -60% 0px" },
    );
    els.forEach((e) => obs.observe(e));
    return () => obs.disconnect();
  }, [sections]);

  const save = async () => {
    const mail = email.trim();
    if (mail && !EMAIL_RE.test(mail)) {
      toast.error("Settings not saved", "The email address does not look right, for example name@example.com.");
      return;
    }
    writePrefs(prefs);
    setBusy(true);
    try {
      if (user && name.trim() && name !== (user.display_name ?? "")) await endpoints.patchMe({ display_name: name.trim() });
      if (user && mail !== (user.email ?? "")) await endpoints.patchMe({ email: mail });
      if (serverPrefs) {
        await endpoints.patchPreferences({
          density: prefs.density,
          reduce_motion: prefs.reduceMotion,
          time_zone: prefs.timeZone,
          date_format: prefs.dateFormat,
        });
      }
      if (serverNotif) {
        await endpoints.patchMyNotifications({
          events: Object.fromEntries(Object.entries(notif).map(([k, v]) => [k, { in_app: v }])),
        });
        void qc.invalidateQueries({ queryKey: ["notifications"] });
      }
      setDirty(false);
      void reload().catch(() => undefined); // the top bar shows the new name
      toast.success("Settings saved");
    } catch (e) {
      toast.error("Settings not saved", e instanceof Error ? e.message : undefined);
    } finally {
      setBusy(false);
    }
  };

  const [creatingToken, setCreatingToken] = useState(false);
  const createToken = async () => {
    if (creatingToken) return;
    setCreatingToken(true);
    try {
      const t = await endpoints.createMyToken(tokenName.trim() || "cli");
      setNewToken(t.token);
      setTokenName("");
      void qc.invalidateQueries({ queryKey: ["optional", "me-tokens"] });
    } catch (e) {
      toast.error("Token not created", e instanceof Error ? e.message : undefined);
    } finally {
      setCreatingToken(false);
    }
  };

  const set = (p: Partial<Prefs>) => {
    setPrefs((x) => ({ ...x, ...p }));
    setDirty(true);
  };

  return (
    <Content maxWidth={1100}>
      <div className="ph">
        <div>
          <h1>{t("settingsPage.settings")}</h1>
        </div>
        <Button variant="primary" onClick={() => void save()} loading={busy}>
          Save changes{dirty ? " ·" : ""}
        </Button>
      </div>
      <section className="g g-side-l">
        <nav className="subnav-list" aria-label={t("settingsPage.settings_sections")}>
          {sections.map(([id, label]) => (
            <a key={id} className={`btn ghost${active === id ? " on" : ""}`} href={`#${id}`} aria-current={active === id ? "true" : undefined} onClick={() => setActive(id)}>
              {label}
            </a>
          ))}
        </nav>
        <div className="stack s16">
          <div className="card stack s16" id="profile">
            <h2>{t("settingsPage.profile")}</h2>
            <Avatar name={name || user?.username || "?"} size="lg" />
            <div className="g g-2">
              <div className="fld">
                <label htmlFor="st-n">{t("settingsPage.name")}</label>
                <input
                  id="st-n"
                  maxLength={128}
                  className="inp"
                  value={name}
                  onChange={(e) => {
                    setName(e.target.value);
                    setDirty(true);
                  }}
                />
              </div>
              <div className="fld">
                <label htmlFor="st-e">{t("settingsPage.email")}</label>
                <input
                  id="st-e"
                  className="inp"
                  type="email"
                  autoComplete="email"
                  value={email}
                  placeholder={t("settingsPage.not_set")}
                  onChange={(e) => {
                    setEmail(e.target.value);
                    setDirty(true);
                  }}
                />
              </div>
            </div>
            <div className="g g-2">
              <div className="fld">
                <label htmlFor="st-r">{t("settingsPage.role")}</label>
                <input id="st-r" className="inp" value={user ? `${roleLabel(user.role)} · set by admin` : ""} disabled />
              </div>
              <div className="fld">
                <label htmlFor="st-u">{t("settingsPage.username")}</label>
                <input id="st-u" className="inp mono" value={user?.username ?? ""} disabled />
              </div>
            </div>
          </div>

          <div className="card stack" id="appearance">
            <h2>{t("settingsPage.appearance")}</h2>
            <div className="fld">
              <span className="lbl">{t("settingsPage.density")}</span>
              <Segmented
                label={t("settingsPage.density")}
                value={prefs.density}
                onChange={(v) => set({ density: v })}
                options={[
                  { value: "comfortable", label: "Comfortable" },
                  { value: "compact", label: "Compact" },
                ]}
              />
            </div>
            <label className="swrow">
              <input type="checkbox" className="sw" checked={prefs.severityShapes} onChange={(e) => set({ severityShapes: e.target.checked })} /> Show
              severity shapes as well as colour
            </label>
            <label className="swrow">
              <input type="checkbox" className="sw" checked={prefs.reduceMotion} onChange={(e) => set({ reduceMotion: e.target.checked })} /> Reduce
              motion
            </label>
          </div>

          <div className="card stack" id="notifications">
            <h2>{t("settingsPage.notifications")}</h2>
            <p className="xs faint">{t("settingsPage.what_the_bell_shows")}</p>
            {EVENTS.filter(([k]) => serverNotif?.[k]).map(([k, label]) => (
              <label className="swrow" key={k}>
                <input
                  type="checkbox"
                  className="sw"
                  checked={notif[k] ?? true}
                  onChange={(e) => {
                    setNotif((n) => ({ ...n, [k]: e.target.checked }));
                    setDirty(true);
                  }}
                />{" "}
                {label}
              </label>
            ))}
          </div>

          <PasswordCard />

          <div className="card stack" id="tokens">
            <div className="row between">
              <h2>{t("settingsPage.cli_and_api_tokens")}</h2>
              <div className="row">
                <input
                  className="inp sm"
                  style={{ width: 160 }}
                  placeholder={t("settingsPage.laptop_cli")}
                  aria-label={t("settingsPage.token_name")}
                  maxLength={128}
                  value={tokenName}
                  onChange={(e) => setTokenName(e.target.value)}
                />
                <Button size="sm" loading={creatingToken} onClick={() => void createToken()} disabled={!tokensQ.data && !tokensQ.isLoading}>
                  + New personal token
                </Button>
              </div>
            </div>
            {newToken && (
              <div className="banner sm" role="status">
                <span>
                  <b>{t("settingsPage.copy_this_token_now_it")}</b> <span className="mono" style={{ wordBreak: "break-all" }}>{newToken}</span>
                </span>
                <button
                  className="btn sm"
                  type="button"
                  onClick={() =>
                    void navigator.clipboard.writeText(newToken).then(
                      () => toast.success("Copied", "Paste it where your CLI or script reads it."),
                      () => toast.error("Copy failed", "Select the token and copy it by hand."),
                    )
                  }
                >
                  Copy
                </button>
              </div>
            )}
            {((Array.isArray(tokensQ.data) ? tokensQ.data : []) as PersonalToken[])
              .filter((t) => !t.revoked)
              .map((t) => (
                <div className="guard" key={t.id}>
                  <span className="gt">
                    <b className="sm" style={{ color: "var(--text)" }}>
                      {t.name}
                    </b>
                    <br />
                    <span className="xs">
                      {t.prefix ? `${t.prefix}… · ` : ""}created {fmtDate(t.created_at)}
                      {t.expires_at ? ` · expires ${fmtDate(t.expires_at)}` : ""}
                    </span>
                  </span>
                  <Button
                    size="sm"
                    onClick={() =>
                      void endpoints.deleteMyToken(t.id).then(
                        () => {
                          toast.success("Token revoked", `${t.name} no longer works.`);
                          void qc.invalidateQueries({ queryKey: ["optional", "me-tokens"] });
                        },
                        (e: Error) => toast.error("Not revoked", e.message),
                      )
                    }
                  >
                    Revoke
                  </Button>
                </div>
              ))}
            <div className="code cmd" style={{ padding: "10px 14px", fontSize: 12, whiteSpace: "pre-wrap" }}>
              {"curl -H 'Authorization: Bearer <token>' " + (HOSTED_PREVIEW ? "https://<your-codekavach-server>" : typeof window !== "undefined" ? window.location.origin : "") + "/api/v1/stats\ncodekavach scan . --privacy-level L3 --provider mock"}
            </div>
          </div>

          <div className="card stack" id="region">
            <h2>{t("settingsPage.region")}</h2>
            <div className="g g-2">
              <div className="fld">
                <label htmlFor="st-z">{t("settingsPage.time_zone")}</label>
                <select id="st-z" className="inp" value={prefs.timeZone} onChange={(e) => set({ timeZone: e.target.value })}>
                  {!ZONES.includes(prefs.timeZone) && <option value={prefs.timeZone}>{prefs.timeZone}</option>}
                  <option value="Asia/Kolkata">{t("settingsPage.asia_kolkata_ist")}</option>
                  <option value="UTC">{t("settingsPage.utc")}</option>
                  <option value="Australia/Sydney">{t("settingsPage.australia_sydney")}</option>
                  <option value="Europe/London">{t("settingsPage.europe_london")}</option>
                </select>
              </div>
            </div>
            <div className="fld">
              <label htmlFor="st-d">{t("settingsPage.date_format")}</label>
              <select id="st-d" className="inp" value={prefs.dateFormat} onChange={(e) => set({ dateFormat: e.target.value as Prefs["dateFormat"] })}>
                <option value="long">{t("settingsPage.12_nov_2026")}</option>
                <option value="iso">2026-11-12</option>
              </select>
            </div>
          </div>

          {orgAdmin ? <OrgDefaults /> : reportAdmin && <ReportTextForm />}
        </div>
      </section>
    </Content>
  );
}

/** The caller's own password; the server keeps this session and signs out the others. */
function PasswordCard() {
  const toast = useToast();
  const [form, setForm] = useState({ current: "", next: "", again: "" });
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const submit = async () => {
    setErr(null);
    const problem = newPasswordProblem(form);
    if (problem) return setErr(problem);
    setBusy(true);
    try {
      const r = await endpoints.changeMyPassword({ current_password: form.current, new_password: form.next });
      setForm({ current: "", next: "", again: "" });
      toast.success(
        "Password changed",
        r.revoked === 1 ? "Ended 1 other session or token; this one stays signed in." : r.revoked ? `Ended ${r.revoked} other sessions and tokens; this one stays signed in.` : "This session stays signed in.",
      );
    } catch (e) {
      setErr(e instanceof Error ? e.message : "The password was not changed.");
    } finally {
      setBusy(false);
    }
  };
  return (
    <form
      className="card stack"
      id="password"
      onSubmit={(e) => {
        e.preventDefault();
        void submit();
      }}
    >
      <h2>{t("settingsPage.password")}</h2>
      <div className="fld">
        <label htmlFor="pw-c">{t("settingsPage.current_password")}</label>
        <input id="pw-c" className="inp" type="password" autoComplete="current-password" value={form.current} onChange={(e) => setForm({ ...form, current: e.target.value })} />
      </div>
      <div className="g g-2">
        <div className="fld">
          <label htmlFor="pw-n">{t("settingsPage.new_password")}</label>
          <input id="pw-n" className="inp" type="password" autoComplete="new-password" value={form.next} onChange={(e) => setForm({ ...form, next: e.target.value })} />
        </div>
        <div className="fld">
          <label htmlFor="pw-a">{t("settingsPage.new_password_again")}</label>
          <input id="pw-a" className="inp" type="password" autoComplete="new-password" value={form.again} onChange={(e) => setForm({ ...form, again: e.target.value })} />
        </div>
      </div>
      <p className="xs faint">{t("settingsPage.at_least_10_characters_your")}</p>
      {err && (
        <div className="banner bad sm" role="alert">
          {err}
        </div>
      )}
      <div>
        <Button type="submit" loading={busy}>
          Change password
        </Button>
      </div>
    </form>
  );
}

/** What the reports of this organisation print, for its administrator who does not run the server. */
function ReportTextForm() {
  const settings = useSettings();
  const save = useSaveReportText();
  const toast = useToast();
  const [form, setForm] = useState<ReportText | null>(null);
  useEffect(() => {
    if (settings.data) {
      const { org_name, report_title = "", classification = "" } = settings.data;
      setForm({ org_name, report_title, classification });
    }
  }, [settings.data]);
  if (!form) return <Skeleton />;
  const input = (key: keyof ReportText, maxLength: number, required: boolean) => (id: string, help: string | undefined) => (
    <Input id={id} aria-describedby={help} required={required} maxLength={maxLength} value={form[key]} onChange={(e) => setForm({ ...form, [key]: e.target.value })} />
  );
  return (
    <form
      className="card stack"
      id="organisation"
      onSubmit={async (e) => {
        e.preventDefault();
        try {
          await save.mutateAsync(form);
          toast.success(t("settingsPage.report_text_saved"));
        } catch (err) {
          toast.error(t("settingsPage.report_text_not_saved"), err instanceof Error ? err.message : undefined);
        }
      }}
    >
      <h2>{t("settingsPage.report_text")}</h2>
      <Field label={t("settingsPage.organisation_name")} help={t("settingsPage.organisation_name_help")}>
        {input("org_name", 200, false)}
      </Field>
      <div className="g g-2">
        <Field label={t("settingsPage.report_title")}>{input("report_title", 200, true)}</Field>
        <Field label={t("settingsPage.classification")} help={t("settingsPage.classification_help")}>
          {input("classification", 64, true)}
        </Field>
      </div>
      <div>
        <Button type="submit" loading={save.isPending}>
          {t("settingsPage.save_report_text")}
        </Button>
      </div>
    </form>
  );
}

/** Organisation defaults, shown to admins: pre-filled in every new scan. */
function OrgDefaults() {
  const settings = useSettings();
  const providers = useProviders();
  const save = useSaveSettings();
  const toast = useToast();
  const [form, setForm] = useState<Settings | null>(null);
  useEffect(() => {
    if (settings.data) setForm(settings.data);
  }, [settings.data]);
  const prov = (providers.data ?? []).find((p) => p.id === form?.default_provider);
  // Models that answer on the client's own machines; the offline doubles review nothing.
  const onSite = (providers.data ?? []).filter((p) => (p.local && p.configured && !["mock", "replay"].includes(p.id)) || p.id === form?.local_provider);
  // The pair every new scan starts from: a level the provider refuses would open the scan form
  // already blocked ("needs L3 or stricter"), so say it here and do not save it.
  const floorBlocked =
    !!form && !!prov?.min_level && form.default_privacy_level !== "L0" && !atLeastAsStrict(form.default_privacy_level, prov.min_level);
  return (
    <form
      className="card stack"
      id="organisation"
      onSubmit={async (e) => {
        e.preventDefault();
        if (!form || floorBlocked) return;
        try {
          await save.mutateAsync({
            default_provider: form.default_provider,
            default_model: form.default_model,
            default_privacy_level: form.default_privacy_level,
            local_provider: form.local_provider || null,
            ...(form.local_provider ? { local_routing: form.local_routing ?? "by_level" } : {}),
            org_name: (form.org_name ?? "").trim(),
            ...(form.report_title?.trim() ? { report_title: form.report_title.trim() } : {}),
            ...(form.classification?.trim() ? { classification: form.classification.trim() } : {}),
          });
          toast.success("Organisation defaults saved");
        } catch (err) {
          toast.error("Defaults were not saved", err instanceof Error ? err.message : undefined);
        }
      }}
    >
      <div className="row between">
        <h2>{t("settingsPage.organisation_defaults")}</h2>
        <span className="xs faint">{t("settingsPage.admins_only_used_by_every")}</span>
      </div>
      {!form ? (
        <Skeleton />
      ) : (
        <>
          <div className="g g-2">
            <div className="fld">
              <label htmlFor="od-p">{t("settingsPage.default_provider")}</label>
              <select
                id="od-p"
                className="inp"
                value={form.default_provider}
                onChange={(e) => {
                  const p = providers.data?.find((x) => x.id === e.target.value);
                  setForm({ ...form, default_provider: e.target.value, default_model: p?.default_model ?? null });
                }}
              >
                {(providers.data ?? []).map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </select>
            </div>
            <div className="fld">
              <label htmlFor="od-m">{t("settingsPage.default_model")}</label>
              <select id="od-m" className="inp" value={form.default_model ?? ""} onChange={(e) => setForm({ ...form, default_model: e.target.value })}>
                {(prov?.models.length ? prov.models : [form.default_model ?? ""]).map((m) => (
                  <option key={m} value={m}>
                    {m || "Provider default"}
                  </option>
                ))}
              </select>
            </div>
          </div>
          <div className="g g-2">
            <div className="fld">
              <label htmlFor="od-l">{t("settingsPage.default_privacy_level")}</label>
              <select id="od-l" className="inp" value={form.default_privacy_level} aria-invalid={floorBlocked || undefined} aria-describedby={floorBlocked ? "od-l-err" : undefined} onChange={(e) => setForm({ ...form, default_privacy_level: e.target.value as PrivacyLevel })}>
                {PRIVACY_LEVELS.map((l) => (
                  <option key={l} value={l}>
                    {l} · {LEVEL_NAME[l]}
                  </option>
                ))}
              </select>
            </div>
            <div className="fld">
              <label htmlFor="od-o">{t("settingsPage.organisation_name")}</label>
              <input id="od-o" className="inp" maxLength={200} value={form.org_name ?? ""} aria-describedby="od-o-help" onChange={(e) => setForm({ ...form, org_name: e.target.value })} />
              <span id="od-o-help" className="xs faint">
                {t("settingsPage.organisation_name_help")}
              </span>
            </div>
          </div>
          <div className="g g-2">
            <div className="fld">
              <label htmlFor="od-lp">{t("settingsPage.local_provider")}</label>
              <select id="od-lp" className="inp" value={form.local_provider ?? ""} aria-describedby="od-lp-help" onChange={(e) => setForm({ ...form, local_provider: e.target.value || null })}>
                <option value="">{t("settingsPage.local_provider_none")}</option>
                {onSite.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </select>
              <span id="od-lp-help" className="xs faint">
                {t("settingsPage.local_provider_help")}
              </span>
            </div>
            {form.local_provider && (
              <div className="fld">
                <label htmlFor="od-lr">{t("settingsPage.local_routing")}</label>
                <select id="od-lr" className="inp" value={form.local_routing ?? "by_level"} onChange={(e) => setForm({ ...form, local_routing: e.target.value as LocalRouting })}>
                  <option value="by_level">{t("settingsPage.local_routing_by_level")}</option>
                  <option value="local_first">{t("settingsPage.local_routing_local_first")}</option>
                </select>
              </div>
            )}
          </div>
          <div className="g g-2">
            <Field label={t("settingsPage.report_title")}>
              {(id, d) => <Input id={id} aria-describedby={d} required maxLength={200} value={form.report_title ?? ""} onChange={(e) => setForm({ ...form, report_title: e.target.value })} />}
            </Field>
            <Field label={t("settingsPage.classification")} help={t("settingsPage.classification_help")}>
              {(id, d) => <Input id={id} aria-describedby={d} required maxLength={64} value={form.classification ?? ""} onChange={(e) => setForm({ ...form, classification: e.target.value })} />}
            </Field>
          </div>
          {floorBlocked && (
            <div id="od-l-err" className="banner warn sm" role="alert">
              {prov?.name} needs {prov?.min_level} or stricter. Choose a stricter level or another provider.
            </div>
          )}
          <div>
            <Button type="submit" loading={save.isPending} disabled={floorBlocked}>
              Save defaults
            </Button>
          </div>
        </>
      )}
    </form>
  );
}
