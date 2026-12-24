import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { api, ApiClient } from "@/api/client";
import { RequireAuth, useSession } from "@/app/session";
import LoginPage from "@/pages/LoginPage";
import { renderPage } from "./support/page";

const TOKEN = "ck_the-token-no-script-may-see"; // pragma: allowlist secret
const ASHA = { id: "u1", username: "asha", role: "admin", tenant_id: "tenant_default" };
const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

/** A server with one account whose session lives in cookies; the token is never in an answer. */
function server() {
  const sent: { url: string; init: RequestInit }[] = [];
  let failing = false;
  const signedIn = () => /ck_csrf=/.test(document.cookie);
  vi.stubGlobal("fetch", async (url: string, init: RequestInit = {}) => {
    sent.push({ url, init });
    const path = url.split("?")[0];
    if (failing) return json(500, {});
    if (path === "/api/v1/auth/login") {
      document.cookie = "ck_csrf=c1; path=/"; // beside it the httponly ck_session, which a page cannot see
      return json(200, { token_type: "cookie", user: ASHA });
    }
    if (path === "/api/v1/auth/logout") {
      document.cookie = "ck_csrf=; max-age=0; path=/";
      return json(200, { ok: true });
    }
    if (path === "/api/v1/auth/me") return signedIn() ? json(200, ASHA) : json(401, {});
    return json(200, []);
  });
  return { sent, fail: (on: boolean) => (failing = on) };
}

function Dashboard() {
  const { user, logout } = useSession();
  return (
    <RequireAuth>
      <p>{`signed in as ${user?.username}`}</p>
      <button onClick={() => void logout()}>Leave</button>
    </RequireAuth>
  );
}

const everythingStored = () => JSON.stringify({ ...sessionStorage, ...localStorage });

describe("the dashboard's session", () => {
  beforeEach(() => {
    api.setMockHandler(null);
    api.forgetSession();
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    document.cookie = "ck_csrf=; max-age=0; path=/";
    sessionStorage.clear();
    localStorage.clear();
  });

  it("asks for a cookie, and leaves nothing of the session in the browser's storage", async () => {
    const { sent } = server();
    renderPage(<LoginPage />, "/login", "/login");
    fireEvent.change(await screen.findByLabelText("Email or username"), { target: { value: "asha" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "a-long-password" } });
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    await waitFor(() => expect(sent.some((c) => c.url.includes("/auth/login"))).toBe(true));
    const login = sent.find((c) => c.url.includes("/auth/login"))!;
    expect(JSON.parse(String(login.init.body))).toMatchObject({ remember: true, session: "cookie" });
    await waitFor(() => expect(screen.queryByRole("button", { name: "Sign in" })).toBeNull());
    expect({ ...sessionStorage }).toEqual({});
    expect(Object.keys({ ...localStorage })).toEqual(["ck-prefs:asha"]); // how to show dates, no secret
  });

  it("is there again after a reload, with no token in any request", async () => {
    const { sent } = server();
    document.cookie = "ck_csrf=c1; path=/";
    renderPage(<Dashboard />);
    expect(await screen.findByText("signed in as asha")).toBeTruthy();
    expect(JSON.stringify(sent)).not.toMatch(/authorization|bearer/i);
  });

  it("does not ask the server who is signed in when nobody is", async () => {
    const { sent } = server();
    renderPage(<LoginPage />, "/login", "/login");
    expect(await screen.findByRole("button", { name: "Sign in" })).toBeTruthy();
    expect(sent.filter((c) => c.url.includes("/auth/me"))).toEqual([]);
  });

  it("does not pretend to be over when the server could not end it", async () => {
    const { sent, fail } = server();
    document.cookie = "ck_csrf=c1; path=/";
    renderPage(<Dashboard />);
    await screen.findByText("signed in as asha");
    fail(true);
    fireEvent.click(screen.getByRole("button", { name: "Leave" }));
    await waitFor(() => expect(sent.some((c) => c.url.includes("/auth/logout"))).toBe(true));
    expect(await screen.findByText("You are still signed in")).toBeTruthy();
    expect(screen.getByText("signed in as asha")).toBeTruthy();
    fail(false);
    fireEvent.click(screen.getByRole("button", { name: "Leave" }));
    await waitFor(() => expect(screen.queryByText("signed in as asha")).toBeNull());
  });

  it("removes the token an earlier release kept", () => {
    sessionStorage.setItem("ck-token", TOKEN);
    localStorage.setItem("ck-token", TOKEN);
    new ApiClient();
    expect(everythingStored()).not.toContain(TOKEN);
  });
});
