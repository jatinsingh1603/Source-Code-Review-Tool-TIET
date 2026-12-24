import {
  createContext,
  Fragment,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { Navigate, useLocation, useNavigate } from "react-router-dom";
import { useQueryClient } from "@tanstack/react-query";
import { api, ApiError } from "@/api/client";
import { endpoints } from "@/api/endpoints";
import { ASK_TIMEOUT_MS, openTabChannel, signOutNotice } from "@/app/tab-sync";
import type { User } from "@/api/types";
import { minimumRoleFor, permissionsFor, roleLabel, type Permission } from "@/lib/permissions";
import { loadPrefsFor } from "@/lib/prefs";
import { routerPath } from "@/lib/env";
import { consumeSsoToken, type GoogleProfile } from "@/lib/sso";
import { Content, Empty, Skeleton } from "@/components/ui";
import ChangePasswordPage from "@/pages/ChangePasswordPage";

interface Session {
  user: User | null;
  loading: boolean;
  permissions: Set<Permission>;
  can: (p: Permission) => boolean;
  login: (username: string, password: string, remember?: boolean) => Promise<User>;
  /** Hosted preview only: sign into the sample data as a Google account's name and email. */
  loginWithGooglePreview: (profile: GoogleProfile) => Promise<User>;
  logout: () => Promise<void>;
  /** Take over a change of the account itself (name, organisations); the pages stay as they are. */
  reload: () => Promise<void>;
  /** Act in another organisation the user belongs to: everything on screen is read again. */
  switchOrganisation: (id: string) => Promise<void>;
  /** Read the account again (after a change the server made part of the session). */
  refresh: () => Promise<void>;
}

const Ctx = createContext<Session | null>(null);

/** Dates render in the signed-in user's time zone and form, so their preferences load first. */
function withPrefs(user: User | null): Promise<void> {
  return loadPrefsFor(user?.username ?? null, () => endpoints.myPreferences());
}

/**
 * A Google sign-in on the server ends at /login#sso_token=<token>: keep the token exactly as a
 * password login does (this tab only) and drop it from the address bar before anything renders.
 */
function adoptSsoToken(): void {
  if (api.isMock || typeof window === "undefined") return;
  const token = consumeSsoToken();
  if (!token) return;
  api.setToken(token);
  signOutNotice.elsewhere = false;
  signOutNotice.expired = false;
}

/** Who is signed in. When their chosen organisation has ended the client drops it, so ask again. */
async function currentUser(): Promise<User> {
  try {
    return await endpoints.me();
  } catch (e) {
    if (e instanceof ApiError && e.code === "tenant_forbidden") return endpoints.me();
    throw e;
  }
}

export function SessionProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  // Counts the changes of organisation. Everything below is built anew for each, so no page,
  // form or selection of one organisation is left on screen, or sent, in another.
  const [entered, setEntered] = useState(0);
  // Without a token of its own, a tab first asks the other open tabs (see tab-sync.ts).
  const [loading, setLoading] = useState<boolean>(() => {
    adoptSsoToken();
    return !api.isMock || api.getToken() !== null;
  });
  const navigate = useNavigate();
  const qc = useQueryClient();
  const signedIn = useRef(false);
  signedIn.current = user !== null;
  const tabs = useRef<ReturnType<typeof openTabChannel> | null>(null);

  useEffect(() => {
    const channel = openTabChannel((m) => {
      if (m.type === "ask") {
        const token = api.getToken();
        if (token) channel.post({ type: "token", token, organisation: api.getOrganisation() });
      } else if (m.type === "token") {
        if (api.getToken()) return;
        api.setToken(m.token);
        api.setOrganisation(m.organisation ?? null);
        currentUser()
          .then(async (u) => {
            await withPrefs(u);
            setUser(u);
          })
          .catch(() => api.setToken(null))
          .finally(() => setLoading(false));
      } else if (m.type === "signed-out" && api.getToken()) {
        api.setToken(null);
        signOutNotice.elsewhere = true;
        setUser(null);
        qc.clear();
        navigate("/login", { replace: true, state: { from: routerPath() } });
      }
    });
    tabs.current = channel;
    return () => {
      channel.close();
      tabs.current = null;
    };
  }, [navigate, qc]);

  useEffect(() => {
    api.onUnauthorised(() => {
      setUser(null);
      qc.clear();
      if (!routerPath().startsWith("/login")) {
        signOutNotice.expired = true;
        navigate("/login", { replace: true, state: { from: routerPath() } });
      }
    });
    api.onOrganisationLost(() => {
      // Not while the session is still loading: `currentUser` then asks again itself.
      if (!signedIn.current) return;
      void endpoints.me().then((u) => {
        qc.clear();
        setUser(u);
        setEntered((n) => n + 1);
        navigate("/", { replace: true });
      }, () => undefined);
    });
    api.onPasswordChangeRequired(() => setUser((u) => (u ? { ...u, must_change_password: true } : u)));
    return () => {
      api.onUnauthorised(null);
      api.onOrganisationLost(null);
      api.onPasswordChangeRequired(null);
    };
  }, [navigate, qc]);

  useEffect(() => {
    if (!api.getToken()) {
      if (api.isMock) {
        setLoading(false);
        return;
      }
      tabs.current?.post({ type: "ask" });
      // No open tab answered: show the sign-in page.
      const t = window.setTimeout(() => {
        if (!api.getToken()) setLoading(false);
      }, ASK_TIMEOUT_MS);
      return () => window.clearTimeout(t);
    }
    let live = true;
    currentUser()
      .then(async (u) => {
        await withPrefs(u);
        if (live) setUser(u);
      })
      .catch(() => live && setUser(null))
      .finally(() => live && setLoading(false));
    return () => {
      live = false;
    };
  }, []);

  const login = useCallback(async (username: string, password: string, remember = false) => {
    const res = await endpoints.login(username, password);
    api.setToken(res.token, remember);
    signOutNotice.elsewhere = false;
    signOutNotice.expired = false;
    await withPrefs(res.user);
    setUser(res.user);
    return res.user;
  }, []);

  const loginWithGooglePreview = useCallback(async (profile: GoogleProfile) => {
    const res = await endpoints.googlePreviewLogin(profile);
    api.setToken(res.token);
    signOutNotice.elsewhere = false;
    signOutNotice.expired = false;
    await withPrefs(res.user);
    setUser(res.user);
    return res.user;
  }, []);

  const logout = useCallback(async () => {
    try {
      await endpoints.logout();
    } catch {
      /* the token is dropped locally either way */
    }
    api.setToken(null);
    tabs.current?.post({ type: "signed-out" });
    void withPrefs(null);
    setUser(null);
    qc.clear();
    navigate("/login", { replace: true });
  }, [navigate, qc]);

  const switchOrganisation = useCallback(
    async (id: string) => {
      const before = api.getOrganisation();
      api.setOrganisation(id);
      try {
        const u = await endpoints.me();
        qc.clear();
        setUser(u);
        setEntered((n) => n + 1);
        // The address may name a scan or a finding of the organisation that was left.
        navigate("/", { replace: true });
      } catch (e) {
        if (api.getOrganisation() === id) api.setOrganisation(before);
        throw e;
      }
    },
    [navigate, qc],
  );

  const reload = useCallback(async () => setUser(await endpoints.me()), []);

  const refresh = useCallback(async () => {
    const u = await endpoints.me();
    // Requests refused before the change must not stay on the pages as errors.
    qc.clear();
    await withPrefs(u);
    setUser(u);
  }, [qc]);

  const value = useMemo<Session>(() => {
    const permissions = permissionsFor(user?.role, user?.permissions);
    return { user, loading, permissions, can: (p) => permissions.has(p), login, loginWithGooglePreview, logout, refresh, reload, switchOrganisation };
  }, [user, loading, login, loginWithGooglePreview, logout, refresh, reload, switchOrganisation]);

  return (
    <Ctx.Provider value={value}>
      <Fragment key={entered}>{children}</Fragment>
    </Ctx.Provider>
  );
}

export function useSession(): Session {
  const v = useContext(Ctx);
  if (!v) throw new Error("useSession must be used inside SessionProvider");
  return v;
}

export function RequireAuth({ children }: { children: ReactNode }) {
  const { user, loading } = useSession();
  const location = useLocation();
  if (loading) {
    return (
      <div style={{ padding: 48, maxWidth: 480 }}>
        <Skeleton />
      </div>
    );
  }
  if (!user) return <Navigate to="/login" replace state={{ from: location.pathname + location.search }} />;
  if (user.must_change_password) return <ChangePasswordPage />;
  return <>{children}</>;
}

/**
 * Whether the signed-in user holds a permission, or true outside a session
 * (unit tests that render a page without one). Used to skip requests the
 * server would answer with 403, which would otherwise show as console errors.
 */
export function useCan(permission: Permission): boolean {
  const v = useContext(Ctx);
  return v ? v.can(permission) : true;
}

/** The signed-in user's role, or undefined outside a session (unit tests). */
export function useRole(): User["role"] | undefined {
  return useContext(Ctx)?.user?.role;
}

/** Presentation-only guard; the server still enforces every request. */
export function RequirePermission({ permission, children }: { permission: Permission; children: ReactNode }) {
  const { can } = useSession();
  if (!can(permission)) return <AccessDenied permission={permission} />;
  return <>{children}</>;
}

export function AccessDenied({ permission }: { permission: Permission }) {
  const role = minimumRoleFor(permission);
  return (
    <Content>
      <div className="card">
        <Empty title="Access denied" action="Back to Overview" to="/">
          {`This area needs the ${roleLabel(role)} role${role === "admin" ? "" : " or higher"}. Ask an administrator if you need access.`}
        </Empty>
      </div>
    </Content>
  );
}
