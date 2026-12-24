import { useState, type FormEvent } from "react";
import { t } from "@/i18n";
import { Navigate, useLocation, useNavigate } from "react-router-dom";
import { useSession } from "@/app/session";
import { signOutNotice } from "@/app/tab-sync";
import { ApiError } from "@/api/client";
import { api } from "@/api/client";
import { Icon, Logo } from "@/components/ui";
import { MockBar } from "@/components/layout/MockBar";
import { HOSTED_PREVIEW, SAMPLE_ADMIN } from "@/lib/env";
import { GoogleSignIn, OidcSignIn } from "@/components/GoogleSignIn";
import { ssoErrorMessage } from "@/lib/sso";

/** Login (landing hero), SCREENS.md §04. Outside the app shell. */
export default function LoginPage() {
  const { login, user, loading } = useSession();
  const navigate = useNavigate();
  const location = useLocation();
  const state = (location.state ?? {}) as { from?: string; expired?: boolean };
  const signedOutElsewhere = signOutNotice.elsewhere;
  const expired = !!state.expired || signOutNotice.expired;
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [remember, setRemember] = useState(false);
  const [error, setError] = useState<string | null>(() => ssoErrorMessage(location.search));
  const [busy, setBusy] = useState(false);
  const next = state.from && state.from !== "/login" ? state.from : "/";

  if (!loading && user) return <Navigate to={next} replace />;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!username.trim() || !password) {
      setError("Enter your email or username and password.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await login(username.trim(), password, remember);
      navigate(next, { replace: true });
    } catch (err) {
      if (err instanceof ApiError && (err.status === 401 || err.status === 400)) {
        setError("The email or username, or the password, is incorrect.");
      } else if (err instanceof ApiError && err.code === "no_organisation") {
        setError("Your account belongs to no organisation. Ask an administrator to add you to one.");
      } else if (err instanceof ApiError && err.status === 429) {
        setError("Too many attempts. Wait a minute and try again.");
      } else if (err instanceof ApiError && err.status === 0) {
        setError("The CodeKavach server cannot be reached.");
      } else {
        setError(err instanceof Error ? err.message : "Sign-in failed.");
      }
    } finally {
      setBusy(false);
    }
  };

  /** The hosted preview has no server to hold accounts: open it with its sample administrator. */
  const explorePreview = () => {
    if (!SAMPLE_ADMIN) return;
    void login(SAMPLE_ADMIN.username, SAMPLE_ADMIN.password).then(() => navigate("/start", { replace: true }));
  };

  const host = typeof window !== "undefined" ? window.location.host : "";

  return (
    <>
    <MockBar />
    <main className="ck" style={{ display: "flex", flexWrap: "wrap", minHeight: "100vh" }}>
      <section
        style={{
          flex: "1 1 520px",
          padding: "clamp(24px, 6vw, 56px)",
          display: "flex",
          flexDirection: "column",
          justifyContent: "space-between",
          gap: 40,
          background: "var(--surface)",
          borderRight: "1px solid var(--border)",
          minWidth: 0,
        }}
      >
        <div className="row" style={{ gap: 12 }}>
          <Logo size={32} />
          <span style={{ fontSize: 20, fontWeight: 700 }}>{t("loginPage.codekavach")}</span>
          <span style={{ fontFamily: "'Noto Sans Devanagari', sans-serif", color: "var(--muted)" }}>कवच</span>
        </div>
        <div className="stack s20" style={{ maxWidth: 560 }}>
          <h1 style={{ fontSize: "clamp(28px, 4vw, 36px)", lineHeight: 1.15, fontWeight: 650, letterSpacing: "-0.025em" }}>
            Get an LLM security review. Keep secrets and personal data local.
          </h1>
          <p className="muted" style={{ fontSize: 16 }}>
            Minimise and measure the business logic you disclose. Every byte that leaves is hashed, checked and written to a
            tamper-evident ledger.
          </p>
          <div className="stack s6">
            <div className="guard">
              <span className="gid">L3</span>
              <span className="gt">{t("loginPage.minimal_slice_by_default_no")}</span>
            </div>
            <div className="guard">
              <span className="gid">I4</span>
              <span className="gt">{t("loginPage.any_privacy_step_failure_aborts")}</span>
            </div>
            <div className="guard">
              <span className="gid">I6</span>
              <span className="gt">{t("loginPage.ledger_payloads_checked_for_listed")}</span>
            </div>
          </div>
        </div>
        <div className="xs faint">{t("loginPage.owasp_code_review_guide_asvs")}</div>
      </section>
      <section
        style={{ flex: "1 1 440px", display: "flex", alignItems: "center", justifyContent: "center", padding: "48px 24px", minWidth: 0 }}
      >
        <form className="card stack s16" style={{ width: "100%", maxWidth: 420, padding: 28 }} onSubmit={submit} noValidate>
          <div>
            <h2 style={{ fontSize: 20, fontWeight: 650 }}>{t("loginPage.sign_in")}</h2>
            <p className="sub" style={{ marginTop: 4 }}>
              {HOSTED_PREVIEW ? "Hosted preview · sample data in this browser" : `Use your account on this server · ${host}`}
            </p>
          </div>
          {expired && !signedOutElsewhere && !error && (
            <div className="banner warn sm">{t("loginPage.your_session_has_ended_sign")}</div>
          )}
          {signedOutElsewhere && !error && (
            <div className="banner sm">{t("loginPage.you_signed_out_in_another")}</div>
          )}
          {SAMPLE_ADMIN && api.isMock && !error && (
            <div className="banner info sm">
              Sample data in your browser. Sign in as <b>{SAMPLE_ADMIN.username}</b> / <b>{SAMPLE_ADMIN.password}</b> (also auditor, developer or viewer
              with <b>kavach-&lt;role&gt;</b>), or choose Explore the preview.
            </div>
          )}
          <div className="fld">
            <label htmlFor="em">{t("loginPage.email_or_username")}</label>
            <input
              id="em"
              className="inp"
              type="text"
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              required
            />
          </div>
          <div className="fld">
            <label htmlFor="pw">{t("loginPage.password")}</label>
            <input
              id="pw"
              className="inp"
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
          </div>
          <div className="row between">
            <label className="swrow">
              <input type="checkbox" className="chk" checked={remember} onChange={(e) => setRemember(e.target.checked)} />{" "}
              {t("loginPage.stay_signed_in")}
            </label>
            <span className="sm faint" title={t("loginPage.ask_an_administrator_to_reset")}>
              Forgot password? Ask an admin.
            </span>
          </div>
          {error && (
            <div className="banner bad sm" role="alert">
              {error}
            </div>
          )}
          <button className="btn" type="submit" style={{ width: "100%" }} disabled={busy} aria-busy={busy || undefined}>
            {busy ? "Signing in…" : "Sign in"}
          </button>
          <GoogleSignIn
            onSignedIn={() => {
              navigate(next, { replace: true });
            }}
            onError={setError}
          />
          <OidcSignIn />
          {SAMPLE_ADMIN && api.isMock && (
            <>
              <div className="hr" />
              <button className="btn ghost" type="button" style={{ width: "100%" }} onClick={explorePreview}>
                <Icon name="play" />
                Explore the preview
              </button>
            </>
          )}
          <p className="xs faint" style={{ textAlign: "center" }}>
            No telemetry leaves this machine.
          </p>
        </form>
      </section>
    </main>
    </>
  );
}
