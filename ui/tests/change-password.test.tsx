import { describe, expect, it } from "vitest";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { api } from "@/api/client";
import { endpoints } from "@/api/endpoints";
import { RequireAuth } from "@/app/session";
import LoginPage from "@/pages/LoginPage";
import { calls, renderPage, serveApi } from "./support/page";

const type = (label: string, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } });
const submit = () => fireEvent.click(screen.getByRole("button", { name: "Change password and continue" }));
const FIRST = "set-by-the-admin"; // pragma: allowlist secret
const OWN = "chosen-by-meera-1"; // pragma: allowlist secret

/** An account whose password an administrator chose, signed in. */
async function signInWithATemporaryPassword(): Promise<void> {
  await serveApi();
  await api.post("/users", { username: "meera", password: FIRST, role: "developer", email: "Meera@x.org" });
  await api.post("/auth/login", { username: "meera@X.org", password: FIRST });
}

describe("A password somebody else chose", () => {
  it("is replaced before anything else opens", async () => {
    await signInWithATemporaryPassword();
    renderPage(
      <RequireAuth>
        <p>the dashboard</p>
      </RequireAuth>,
      "/findings",
      "/findings",
    );
    expect(await screen.findByRole("heading", { name: "Choose a new password" })).toBeTruthy();
    expect(screen.queryByText("the dashboard")).toBeNull();
    await expect(endpoints.projects()).rejects.toMatchObject({ status: 403, code: "password_change_required" });

    type("Current password", FIRST);
    type("New password", "short");
    submit();
    expect(screen.getByRole("alert").textContent).toMatch(/at least 10/);
    type("New password", FIRST);
    type("New password again", FIRST);
    submit();
    expect(screen.getByRole("alert").textContent).toMatch(/differs/);
    expect(calls).not.toContain("POST /me/password");

    type("New password", OWN);
    type("New password again", OWN);
    submit();
    expect(await screen.findByText("the dashboard")).toBeTruthy();
    await expect(endpoints.projects()).resolves.toBeTruthy();
  });

  it("is asked for as soon as the server refuses a request because of it", async () => {
    await serveApi();
    renderPage(
      <RequireAuth>
        <p>the dashboard</p>
      </RequireAuth>,
    );
    expect(await screen.findByText("the dashboard")).toBeTruthy();
    const users = await endpoints.users();
    const self = users.find((u) => u.username === "admin")!;
    await api.patch(`/users/${self.id}`, { must_change_password: true });
    await expect(endpoints.projects()).rejects.toMatchObject({ code: "password_change_required" });
    expect(await screen.findByRole("heading", { name: "Choose a new password" })).toBeTruthy();
  });

  it("lets the person sign out instead", async () => {
    await signInWithATemporaryPassword();
    renderPage(
      <RequireAuth>
        <p>the dashboard</p>
      </RequireAuth>,
    );
    fireEvent.click(await screen.findByRole("button", { name: "Sign out" }));
    await waitFor(() => expect(calls).toContain("POST /auth/logout"));
    await expect(endpoints.me()).rejects.toMatchObject({ status: 401 });
  });
});

describe("Sign-in", () => {
  it("names both ways to say who you are when the details are wrong", async () => {
    await serveApi();
    await endpoints.logout();
    renderPage(<LoginPage />, "/login", "/login");
    type("Email or username", "meera@x.org");
    type("Password", "not-the-password");
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect((await screen.findByRole("alert")).textContent).toBe("The email or username, or the password, is incorrect.");
  });
});
