import { useState, type FormEvent } from "react";
import { t } from "@/i18n";
import { useSession } from "@/app/session";
import { endpoints } from "@/api/endpoints";
import { MockBar } from "@/components/layout/MockBar";
import { Logo } from "@/components/ui";
import { newPasswordProblem } from "@/lib/validate";

/**
 * Shown instead of the dashboard while the account still has a password that somebody else chose
 * (the first administrator's, or one an administrator set). The server answers nothing else until
 * it is replaced, so the only other way on is to sign out. The address stays as it was: after the
 * change the page the user asked for opens.
 */
export default function ChangePasswordPage() {
  const { user, refresh, logout } = useSession();
  const [form, setForm] = useState({ current: "", next: "", again: "" });
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const problem = newPasswordProblem(form);
    setError(problem);
    if (problem) return;
    setBusy(true);
    try {
      await endpoints.changeMyPassword({ current_password: form.current, new_password: form.next });
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : t("changePasswordPage.not_changed"));
      setBusy(false);
    }
  };

  const field = (id: string, label: string, name: keyof typeof form, autoComplete: string) => (
    <div className="fld">
      <label htmlFor={id}>{label}</label>
      <input
        id={id}
        className="inp"
        type="password"
        autoComplete={autoComplete}
        value={form[name]}
        onChange={(e) => setForm({ ...form, [name]: e.target.value })}
        required
      />
    </div>
  );

  return (
    <>
      <MockBar />
      <main className="ck" style={{ display: "flex", alignItems: "center", justifyContent: "center", minHeight: "100vh", padding: 24 }}>
        <form className="card stack s16" style={{ width: "100%", maxWidth: 420, padding: 28 }} onSubmit={submit} noValidate>
          <Logo size={32} />
          <div>
            <h1 style={{ fontSize: 20, fontWeight: 650 }}>{t("changePasswordPage.title")}</h1>
            <p className="sub" style={{ marginTop: 4 }}>
              {t("changePasswordPage.why", { name: user?.username ?? "" })}
            </p>
          </div>
          {/* Lets a password manager file the new password under the right account. */}
          <input type="text" name="username" autoComplete="username" value={user?.username ?? ""} readOnly hidden />
          {field("cp-c", t("changePasswordPage.current"), "current", "current-password")}
          {field("cp-n", t("changePasswordPage.new"), "next", "new-password")}
          {field("cp-a", t("changePasswordPage.again"), "again", "new-password")}
          <p className="xs faint">{t("changePasswordPage.rule")}</p>
          {error && (
            <div className="banner bad sm" role="alert">
              {error}
            </div>
          )}
          <button className="btn" type="submit" style={{ width: "100%" }} disabled={busy} aria-busy={busy || undefined}>
            {t("changePasswordPage.submit")}
          </button>
          <button className="btn ghost" type="button" style={{ width: "100%" }} onClick={() => void logout()}>
            {t("changePasswordPage.sign_out")}
          </button>
        </form>
      </main>
    </>
  );
}
